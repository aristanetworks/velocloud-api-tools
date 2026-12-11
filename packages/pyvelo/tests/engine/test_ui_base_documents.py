import copy
from typing import Any, Final

import pytest
from pyvelo.client.models.configuration.device_settings.root import (
    ModelLanInterfaces,
)
from pyvelo.client.models.configuration.device_settings.segment import SegmentBgp
from pyvelo.engine import layers
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    List,
    Node,
    Object,
    Union,
    node_objects,
    schema_of,
)
from pyvelo.engine.secrets import MASK, is_held, is_secret
from pyvelo.engine.writing import document as write_document
from ui_bases import EdgeFamily, ui_edge, ui_profile
from ui_shape import Layer, Release

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
WAN: Final = schema_of(MODULE_ROOTS["WAN"])
FIREWALL: Final = schema_of(MODULE_ROOTS["firewall"])
GLOBAL: Final = "Global Segment"
HA_INTERFACE: Final = Path((FieldStep("ha"), FieldStep("interface")))
FAMILIES: Final[tuple[EdgeFamily, ...]] = ("edge6X0", "virtual", "edge7105g")
RELEASES: Final[tuple[Release, ...]] = ("6.4", "7.0.1.1")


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
        elif is_secret(field) and not is_held(item):
            kept[key] = MASK
        elif not layers.is_marker(field) and layers.writable(field, layer):
            kept[key] = _stated(field.node, item, layer)
    return kept


def _restated(root: Object, scope: Scope, held: Json, document: Json) -> None:
    value = read_document(root, document, held, ctx=Context(scope)).value
    assert diff(root, held, value, scope) == ()


def _routed_cases() -> list[Any]:
    cases: list[Any] = []
    for release in RELEASES:
        for family in FAMILIES:
            rows = ui_edge(family, release=release)["deviceSettings"][
                "routedInterfaces"
            ]
            cases.extend(
                pytest.param(
                    release,
                    family,
                    None,
                    r["name"],
                    id=f"{release}-{family}-{r['name']}",
                )
                for r in rows
            )
        profile = ui_profile(release=release)
        for model, block in profile["deviceSettings"]["models"].items():
            cases.extend(
                pytest.param(
                    release,
                    None,
                    model,
                    r["name"],
                    id=f"{release}-profile-{model}-{r['name']}",
                )
                for r in block.get("routedInterfaces", [])
            )
    return cases


@pytest.mark.parametrize(("release", "family", "model", "name"), _routed_cases())
def test_a_base_routed_row_restated_is_accepted(
    release: Release, family: EdgeFamily | None, model: str | None, name: str
) -> None:
    layer: Layer = "profile" if family is None else "edge"
    held = (
        ui_edge(family, release=release)["deviceSettings"]
        if family is not None
        else ui_profile(release=release)["deviceSettings"]
    )
    owner = held if model is None else held["models"][model]
    (row,) = [r for r in owner["routedInterfaces"] if r["name"] == name]
    node = DS.field("routed_interfaces").node
    stated = {"_op": "replace", **_stated(node, row, layer)}
    document: Json = {"routedInterfaces": {name: stated}}
    if model is not None:
        document = {"models": {model: document}}
    _restated(DS, Scope(layer, "deviceSettings"), held, document)


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("family", FAMILIES)
def test_a_base_wan_link_restated_is_accepted(
    release: Release, family: EdgeFamily
) -> None:
    held = ui_edge(family, release=release)["WAN"]
    node = WAN.field("links").node
    for link in held["links"]:
        given = {k: v for k, v in link.items() if k != "internalId"}
        stated = {"_op": "replace", **_stated(node, given, "edge")}
        document: Json = {"links": {link["name"]: stated}}
        _restated(WAN, Scope("edge", "WAN"), held, document)


@pytest.mark.parametrize("release", RELEASES)
@pytest.mark.parametrize("family", [None, "edge6X0"])
def test_a_copied_base_network_row_is_accepted(
    release: Release, family: EdgeFamily | None
) -> None:
    layer: Layer = "profile" if family is None else "edge"
    held = (
        ui_profile(release=release)["deviceSettings"]
        if family is None
        else ui_edge(family, release=release)["deviceSettings"]
    )
    after = copy.deepcopy(held)
    networks = after["lan"]["networks"]
    copied = {**copy.deepcopy(networks[0]), "vlanId": 22, "name": "Second"}
    networks.append({**copied, "interfaces": []})
    scope = Scope(layer, "deviceSettings")
    written = write_document(DS, diff(DS, held, after, scope), held, scope)
    value: Any = read_document(DS, written, held, ctx=Context(scope)).value
    (row,) = [n for n in value["lan"]["networks"] if n["vlanId"] == 22]
    assert row["vnfInsertion"] == networks[0]["vnfInsertion"]
    netmask = row["v6Detail"]["addressing"]["netmask"]
    assert netmask == networks[0]["v6Detail"]["addressing"]["netmask"]


def _wireless_cases() -> list[Any]:
    return [
        pytest.param(release, model, r["name"], id=f"{release}-{model}-{r['name']}")
        for release in RELEASES
        for model, block in ui_profile(release=release)["deviceSettings"][
            "models"
        ].items()
        for r in block.get("lan", {}).get("interfaces", [])
        if r["type"] == "wireless"
    ]


@pytest.mark.parametrize(("release", "model", "name"), _wireless_cases())
def test_a_base_wireless_row_restated_is_accepted(
    release: Release, model: str, name: str
) -> None:
    held = ui_profile(release=release)["deviceSettings"]
    rows = held["models"][model]["lan"]["interfaces"]
    (row,) = [r for r in rows if r["name"] == name]
    node = schema_of(ModelLanInterfaces).field("interfaces").node
    stated = _stated(node, row, "profile")
    document: Json = {"models": {model: {"lan": {"interfaces": {name: stated}}}}}
    _restated(DS, Scope("profile", "deviceSettings"), held, document)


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


def _section(module: str, steps: tuple[str, ...]) -> tuple[Object, Json, Json]:
    root = schema_of(MODULE_ROOTS[module])
    held = ui_profile(release="7.0.1.1")[module]
    node: Node = root
    value: Any = held
    for step in steps:
        obj = _object(node, value)
        assert obj is not None
        field = obj.by_key(step)
        assert field is not None, step
        node, value = field.node, value[step]
    return root, held, _stated(node, value, "profile")


def _nested(steps: tuple[str, ...], leaf: Json) -> Json:
    for step in reversed(steps):
        leaf = {step: leaf}
    return leaf


SECTIONS: Final = [
    pytest.param("deviceSettings", ("fips",), id="fips"),
    pytest.param("deviceSettings", ("lldp",), id="lldp"),
    pytest.param("firewall", ("etm",), id="etm"),
]


@pytest.mark.parametrize(("module", "steps"), SECTIONS)
def test_a_base_profile_section_restated_is_accepted(
    module: str, steps: tuple[str, ...]
) -> None:
    root, held, stated = _section(module, steps)
    _restated(root, Scope("profile", module), held, _nested(steps, stated))


def test_the_base_global_segment_bgp_restated_is_accepted() -> None:
    held = ui_profile(release="7.0.1.1")["deviceSettings"]
    (entry,) = [s for s in held["segments"] if s["segment"]["name"] == GLOBAL]
    assert "asn" in entry["bgp"]
    stated = _stated(schema_of(SegmentBgp), entry["bgp"], "profile")
    document: Json = {"segments": {GLOBAL: {"bgp": stated}}}
    _restated(DS, Scope("profile", "deviceSettings"), held, document)


EDITS: Final = [
    pytest.param(
        "deviceSettings", {"fips": {"enabled": True}}, ("fips", "enabled"), id="fips"
    ),
    pytest.param(
        "deviceSettings",
        {"lldp": {"lldp_summary_seconds": 60}},
        ("lldp", "lldpSummarySeconds"),
        id="lldp",
    ),
    pytest.param("firewall", {"etm": {"enabled": True}}, ("etm", "enabled"), id="etm"),
    pytest.param(
        "firewall",
        {"etm": {"security_features": {"idps_enabled": True}}},
        ("etm", "securityFeatures", "idpsEnabled"),
        id="etm-security-features",
    ),
]


@pytest.mark.parametrize(("module", "document", "wires"), EDITS)
def test_an_edit_to_a_modelled_profile_key_plans_a_write(
    module: str, document: Json, wires: tuple[str, ...]
) -> None:
    root = schema_of(MODULE_ROOTS[module])
    held = ui_profile(release="7.0.1.1")[module]
    scope = Scope("profile", module)
    reading = read_document(root, document, held, ctx=Context(scope))
    (edit,) = plan_edits(root, held, reading, scope)
    assert edit.path == Path(tuple(FieldStep(w) for w in wires))


def test_an_edit_to_the_stub_asn_writes_the_asn_the_edge_reads() -> None:
    held = ui_profile(release="7.0.1.1")["deviceSettings"]
    scope = Scope("profile", "deviceSettings")
    document: Json = {"segments": {GLOBAL: {"bgp": {"asn": "65000"}}}}
    reading = read_document(DS, document, held, ctx=Context(scope))
    assert plan_edits(DS, held, reading, scope) != ()
    value: Any = reading.value
    (entry,) = [s for s in value["segments"] if s["segment"]["name"] == GLOBAL]
    assert entry["bgp"]["ASN"] == "65000"
    assert "asn" not in entry["bgp"]


def test_an_edge_document_stating_fips_is_refused() -> None:
    held = ui_edge("edge6X0", release="7.0.1.1")["deviceSettings"]
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            DS,
            {"fips": {"enabled": True}},
            held,
            ctx=Context(Scope("edge", "deviceSettings")),
        )
    assert raised.value.rule == "layer"


def _with_area(area: Json) -> Json:
    held = ui_edge("edge6X0", release="7.0.1.1")["deviceSettings"]
    for row in held["routedInterfaces"]:
        if row["name"] == "GE3":
            row["ospf"] = {**row["ospf"], "enabled": True, "area": area}
            row["override"] = True
    return held


def _area_edits(stored: Json, area: Json) -> tuple[object, ...]:
    scope = Scope("edge", "deviceSettings")
    document: Json = {"routedInterfaces": {"GE3": {"ospf": {"area": area}}}}
    reading = read_document(DS, document, stored, ctx=Context(scope))
    return plan_edits(DS, stored, reading, scope)


@pytest.mark.parametrize(("stored", "stated"), [(5, [5]), ([5], 5), (0, []), ("", 0)])
def test_the_scalar_and_list_forms_of_one_area_are_one_value(
    stored: Json, stated: Json
) -> None:
    assert _area_edits(_with_area(stored), stated) == ()


@pytest.mark.parametrize("stated", [6, [6]])
def test_an_edit_to_a_scalar_area_plans_a_write(stated: Json) -> None:
    assert _area_edits(_with_area(5), stated) != ()
