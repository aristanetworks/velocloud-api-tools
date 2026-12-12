from typing import Final

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine.diff import diff, place_at
from pyvelo.engine.export import named
from pyvelo.engine.json import ABSENT, Absent, Json, is_dict, is_list
from pyvelo.engine.normalize import holds_default
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import schema_of
from ui_bases import ui_profile

DS: Final = schema_of(DeviceSettingsData)
EDGE: Final = Scope("edge", "deviceSettings")
_NAT: Final[dict[str, Json]] = {
    "type": "source",
    "insideCidrIp": "10.0.0.0",
    "insideCidrPrefix": 24,
    "insideNetmask": "255.255.255.0",
    "outsideCidrIp": "10.9.9.9",
    "outsideCidrPrefix": 32,
    "outsideNetmask": "255.255.255.255",
}
_DUAL: Final[dict[str, Json]] = {
    f"{side}_{at}_{part}": value
    for side in ("src", "dest")
    for at in ("inside", "outside")
    for part, value in (
        ("cidr_ip", "10.0.0.0"),
        ("cidr_prefix", 24),
        ("netmask", "255.255.255.0"),
    )
}
_ROUTE: Final[dict[str, Json]] = {
    "destination": "198.51.100.0",
    "netmask": "255.255.255.0",
    "cidrPrefix": "24",
    "gateway": "198.51.100.1",
}
PLACES: Final = [
    ("nat", "rules", _NAT),
    ("nat", "dualRules", _DUAL),
    ("routes", "static", _ROUTE),
    ("routes", "staticV6", _ROUTE),
]


def _module(section: str, items: str, item: dict[str, Json], empty: Json) -> Json:
    return {
        "segments": [
            {
                "segment": {"name": "a", "segmentId": 0},
                section: {items: [{**item, "description": empty}]},
            }
        ]
    }


@pytest.mark.parametrize(("section", "items", "item"), PLACES)
def test_an_empty_and_a_null_description_are_one_value(
    section: str, items: str, item: dict[str, Json]
) -> None:
    stored = _module(section, items, item, "")
    assert diff(DS, stored, _module(section, items, item, None), EDGE) == ()


@pytest.mark.parametrize(("section", "items", "item"), PLACES)
def test_an_empty_description_holds_the_default(
    section: str, items: str, item: dict[str, Json]
) -> None:
    stored = _module(section, items, item, "")
    path = Path(
        (
            FieldStep("segments"),
            ItemStep("a"),
            FieldStep(section),
            FieldStep(items),
            AtStep(0),
            FieldStep("description"),
        )
    )
    place = place_at(DS, stored, path, EDGE)
    assert place is not None
    assert holds_default(place, "", EDGE)


def _interfaces(layer: Layer, empty: Json | Absent) -> tuple[Json, Path]:
    item: dict[str, Json] = {"name": "GE3"}
    if not isinstance(empty, Absent):
        item["description"] = empty
    if layer == "edge":
        return {"routedInterfaces": [item]}, Path(
            (FieldStep("routedInterfaces"), ItemStep("GE3"), FieldStep("description"))
        )
    return {"models": {"edge6X0": {"routedInterfaces": [item]}}}, Path(
        (
            FieldStep("models"),
            EntryStep("edge6X0"),
            FieldStep("routedInterfaces"),
            ItemStep("GE3"),
            FieldStep("description"),
        )
    )


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_empty_interface_description_is_no_description(layer: Layer) -> None:
    scope = Scope(layer, "deviceSettings")
    stored, path = _interfaces(layer, "")
    place = place_at(DS, stored, path, scope)
    assert place is not None
    assert holds_default(place, "", scope)
    assert diff(DS, stored, _interfaces(layer, ABSENT)[0], scope) == ()
    assert diff(DS, _interfaces(layer, ABSENT)[0], stored, scope) == ()


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_interface_description_with_text_is_a_change(layer: Layer) -> None:
    scope = Scope(layer, "deviceSettings")
    stored, _ = _interfaces(layer, "uplink")
    assert diff(DS, stored, _interfaces(layer, ABSENT)[0], scope) != ()


def test_an_export_leaves_out_an_empty_interface_description() -> None:
    profile = ui_profile()["deviceSettings"]
    interfaces = profile["models"]["edge6X0"]["routedInterfaces"]
    interfaces[0]["description"] = ""
    interfaces[1]["description"] = "uplink"
    exported = named(DS, profile, Scope("profile", "deviceSettings"))
    assert is_dict(exported)
    models = exported["models"]
    assert is_dict(models)
    family = models["edge6X0"]
    assert is_dict(family)
    shown = family["routed_interfaces"]
    assert is_list(shown)
    first, second = shown[0], shown[1]
    assert is_dict(first)
    assert is_dict(second)
    assert "description" not in first
    assert second["description"] == "uplink"
