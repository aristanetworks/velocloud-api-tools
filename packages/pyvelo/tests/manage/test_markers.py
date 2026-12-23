from collections.abc import Iterator
from typing import Annotated

import pytest
from pydantic import BaseModel
from pyvelo.manage import markers
from pyvelo.manage.markers import (
    KeysOfSite,
    keys_of_site,
    keys_of_sites,
    map_keys,
    marker_sites,
)
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.ownership import KeysOf, Ref


def test_keys_of_sites() -> None:
    profile_vlans = KeysOf("profile", ("vlans",), cascade=True)
    assert keys_of_sites() == (
        KeysOfSite("Edge", ("vlans",), profile_vlans, "Profile"),
        KeysOfSite("Edge", ("overrides", "vlans"), profile_vlans, "Profile"),
    )


def test_marker_sites_walk_a_value_missing_a_field() -> None:
    sites = list(marker_sites(Edge.model_construct(name="e", profile="p")))
    assert [(s.marker, s.value, s.path) for s in sites if s.path == ("profile",)] == [
        (Ref("Profile"), "p", ("profile",))
    ]


def test_a_ref_site_targets_the_resource_it_names() -> None:
    sites = list(marker_sites(Edge.model_construct(name="e", profile="p")))
    (ref,) = (s for s in sites if s.path == ("profile",))
    keys_of = [s for s in sites if isinstance(s.marker, KeysOf)]
    assert ref.referenced == ResourceKey("Profile", "p")
    assert keys_of
    assert all(s.referenced is None for s in keys_of)


def test_map_keys_keep_the_map_order() -> None:
    assert map_keys({"b": 1, "a": 2}) == ("b", "a")
    assert map_keys(None, ("vlans",)) == ()


class _Lan(BaseModel):
    owner: Annotated[str, Ref("Profile")]
    vlans: Annotated[dict[str, int], KeysOf("owner", ("vlans",))]


class _NestedLan(BaseModel):
    vlans: Annotated[dict[str, int], KeysOf("profile", ("vlans",))]


class _Nested(BaseModel):
    profile: Annotated[str, Ref("Edge")]
    lan: _NestedLan


class _InMap(BaseModel):
    lans: dict[str, _Lan]


class _InAnnotatedMap(BaseModel):
    lans: dict[str, Annotated[_Lan, "item"]]


class _InOptionalItems(BaseModel):
    lans: tuple[_Lan | None, ...]


class _OnItems(BaseModel):
    owner: Annotated[str, Ref("Profile")]
    vlans: dict[str, Annotated[str, KeysOf("owner", ("vlans",))]]


class _InNestedMap(BaseModel):
    lans: dict[str, dict[str, _Lan]]


class _NoRef(BaseModel):
    owner: str
    vlans: Annotated[dict[str, int], KeysOf("owner", ("vlans",))]


@pytest.fixture
def resources(monkeypatch: pytest.MonkeyPatch) -> Iterator[dict[str, type[BaseModel]]]:
    found: dict[str, type[BaseModel]] = {}
    monkeypatch.setattr(markers, "RESOURCES", found)
    keys_of_sites.cache_clear()
    keys_of_site.cache_clear()
    yield found
    keys_of_sites.cache_clear()
    keys_of_site.cache_clear()


def test_a_keys_of_in_a_nested_model_resolves_its_via_at_the_resource(
    resources: dict[str, type[BaseModel]],
) -> None:
    resources["Edge"] = _Nested
    site = keys_of_site("Edge", ("lan", "vlans"))
    assert (site.path, site.target) == (("lan", "vlans"), "Edge")


@pytest.mark.parametrize(
    "model", [_InMap, _InAnnotatedMap, _InOptionalItems, _OnItems, _InNestedMap]
)
def test_a_keys_of_in_the_items_of_a_map_or_list_is_refused(
    resources: dict[str, type[BaseModel]], model: type[BaseModel]
) -> None:
    resources["Edge"] = model
    field = "vlans" if model is _OnItems else "lans"
    message = rf"^{model.__name__}\.{field} holds a KeysOf in its items$"
    with pytest.raises(TypeError, match=message):
        keys_of_sites()


def test_a_keys_of_whose_via_is_not_a_ref_is_refused(
    resources: dict[str, type[BaseModel]],
) -> None:
    resources["Edge"] = _NoRef
    with pytest.raises(TypeError, match=r"^_NoRef\.owner is not a Ref field$"):
        keys_of_sites()
