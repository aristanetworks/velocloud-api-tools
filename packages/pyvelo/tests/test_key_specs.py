import json
from typing import Annotated

import pytest
from pydantic import Field, ValidationError
from pyvelo.client.models.configuration.device_settings.segment import (
    SegmentOspf,
    StaticRoute,
)
from pyvelo.core import (
    KeyField,
    VcoModel,
)
from pyvelo.core.fields import get_key_field

from .list_models import Rule


def test_keyfield_needs_a_path() -> None:
    with pytest.raises(TypeError):
        _ = KeyField()


class Keyed(VcoModel):
    one: Annotated[list[Rule], KeyField("a")] = Field(default_factory=list)
    two: Annotated[list[Rule], KeyField("a", "b")] = Field(default_factory=list)
    alt: Annotated[list[Rule], KeyField("a", alt="i")] = Field(default_factory=list)
    none: list[Rule] = Field(default_factory=list)


def test_the_key_field_of_a_list_is_found() -> None:
    found = {
        name: get_key_field(field_info)
        for name, field_info in Keyed.model_fields.items()
    }
    assert {name: key and (key.key_paths, key.alt) for name, key in found.items()} == {
        "one": (("a",), None),
        "two": (("a", "b"), None),
        "alt": (("a",), "i"),
        "none": None,
    }


def test_an_ospf_area_stored_without_a_name_reads_as_the_empty_text() -> None:
    ospf = SegmentOspf.model_validate({"areas": [{"id": 1, "name": "Corp"}, {"id": 2}]})
    assert [area.name for area in ospf.areas] == ["Corp", ""]


def static_route(destination: str, prefix: object) -> dict[str, object]:
    return {
        "destination": destination,
        "netmask": "255.255.255.0",
        "cidrPrefix": prefix,
        "gateway": "192.168.1.1",
        "wanInterface": "GE3",
    }


@pytest.mark.parametrize(
    ("given", "held"),
    [(24, "24"), ("24", "24"), ("024", "024"), (0, "0")],
    ids=["int", "text", "text-with-a-leading-zero", "zero"],
)
def test_a_static_routes_prefix_is_held_as_text(given: object, held: str) -> None:
    route = StaticRoute.model_validate(static_route("10.0.0.0", given))
    assert route.cidr_prefix == held
    assert type(route.cidr_prefix) is str
    json_route = StaticRoute.model_validate_json(
        json.dumps(static_route("10.0.0.0", given))
    )
    assert json_route.cidr_prefix == held


@pytest.mark.parametrize("given", [True, False, 24.0, None])
def test_a_static_routes_prefix_that_is_no_text_or_whole_number_is_refused(
    given: object,
) -> None:
    with pytest.raises(ValidationError):
        _ = StaticRoute.model_validate(static_route("10.0.0.0", given))
