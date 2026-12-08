import copy
from typing import Any, Final

import pytest
from pyvelo.engine import layers
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, read_document
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    List,
    Node,
    Object,
    Union,
    node_objects,
    schema_of,
)
from ui_bases import EdgeFamily, ui_edge, ui_profile
from ui_shape import Layer

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
WAN: Final = schema_of(MODULE_ROOTS["WAN"])
HA_INTERFACE: Final = Path((FieldStep("ha"), FieldStep("interface")))
FAMILIES: Final[tuple[EdgeFamily, ...]] = ("edge6X0", "virtual", "edge7105g")


def _object(node: Node, value: dict[str, Any]) -> Object | None:
    if isinstance(node, List):
        return _object(node.item, value)
    if isinstance(node, Union) and node.tag is not None:
        index = node.tag.read(value)
        if index is not None:
            return _object(node.variants[index], value)
    found = node_objects(node)
    return found[0] if found else None


def _stated(node: Node, value: Any, layer: Layer) -> Any:
    if isinstance(value, list):
        return [_stated(node, item, layer) for item in value]
    if not isinstance(value, dict):
        return value
    obj = _object(node, value)
    if obj is None:
        return value
    kept: dict[str, Any] = {}
    for key, item in value.items():
        field = obj.by_key(key)
        if field is None:
            kept[key] = item
        elif not layers.is_marker(field) and layers.writable(field, layer):
            kept[key] = _stated(field.node, item, layer)
    return kept


def _restated(root: Object, scope: Scope, held: Json, document: Json) -> None:
    value = read_document(root, document, held, ctx=Context(scope)).value
    assert diff(root, held, value, scope) == ()


def _routed_cases() -> list[Any]:
    cases: list[Any] = []
    for family in FAMILIES:
        rows = ui_edge(family)["deviceSettings"]["routedInterfaces"]
        cases.extend(
            pytest.param(family, None, r["name"], id=f"{family}-{r['name']}")
            for r in rows
        )
    for model, block in ui_profile()["deviceSettings"]["models"].items():
        cases.extend(
            pytest.param(None, model, r["name"], id=f"profile-{model}-{r['name']}")
            for r in block.get("routedInterfaces", [])
        )
    return cases


@pytest.mark.parametrize(("family", "model", "name"), _routed_cases())
def test_a_base_routed_row_restated_is_accepted(
    family: EdgeFamily | None, model: str | None, name: str
) -> None:
    layer: Layer = "profile" if family is None else "edge"
    held = (
        ui_edge(family)["deviceSettings"]
        if family is not None
        else ui_profile()["deviceSettings"]
    )
    owner = held if model is None else held["models"][model]
    (row,) = [r for r in owner["routedInterfaces"] if r["name"] == name]
    node = DS.field("routed_interfaces").node
    stated = {"_op": "replace", **_stated(node, row, layer)}
    document: Json = {"routedInterfaces": {name: stated}}
    if model is not None:
        document = {"models": {model: document}}
    _restated(DS, Scope(layer, "deviceSettings"), held, document)


@pytest.mark.parametrize("family", FAMILIES)
def test_a_base_wan_link_restated_is_accepted(family: EdgeFamily) -> None:
    held = ui_edge(family)["WAN"]
    node = WAN.field("links").node
    for link in held["links"]:
        given = {k: v for k, v in link.items() if k != "internalId"}
        stated = {"_op": "replace", **_stated(node, given, "edge")}
        document: Json = {"links": {link["name"]: stated}}
        _restated(WAN, Scope("edge", "WAN"), held, document)


def _modules(family: EdgeFamily) -> dict[str, Any]:
    return {m: v for m, v in ui_edge(family).items() if m in MODULE_ROOTS}


@pytest.mark.parametrize("family", FAMILIES)
def test_ha_interface_is_not_checked_while_ha_is_disabled(family: EdgeFamily) -> None:
    stored = _modules(family)
    assert stored["deviceSettings"]["ha"]["enabled"] is False
    for whole in (None, True):
        found = judge_save("edge", stored, stored, whole=whole)
        assert [f for f in found if f.data.get("set") == "interface"] == []
    enabled = copy.deepcopy(stored)
    enabled["deviceSettings"]["ha"].update(enabled=True, interface="GE99")
    found = judge_save("edge", stored, enabled)
    unknown = {"set": "interface", "value": "GE99"}
    assert [(f.rule, f.severity, f.path, f.data) for f in found] == [
        ("reference_unknown", "refusal", HA_INTERFACE, unknown)
    ]
