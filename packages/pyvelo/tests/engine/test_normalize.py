from typing import Annotated, get_args

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import Field as PydanticField
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.device_settings.segment import DeviceSegment
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.models.configuration.wan.link import WanLinkCosEntry
from pyvelo.core import VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import normalize as normalize_module
from pyvelo.engine.annotations import (
    Default,
    NoDefault,
    OwnOrder,
    ServerOwned,
    ipv6_text,
)
from pyvelo.engine.diff import diff
from pyvelo.engine.json import ABSENT, Json, is_dict, is_list, same_json
from pyvelo.engine.normalize import (
    MODULE_RULES,
    NO_REWRITE_FACTS,
    ModuleRules,
    canon,
    default_of,
    is_owned,
    is_readded,
    layer_default,
    new_item_id_field,
    normalize,
    own_order,
    vco_rewrites,
)
from pyvelo.engine.paths import AtStep, FieldStep, Path
from pyvelo.engine.places import Layer, Place, Scope, field_place, root_place
from pyvelo.engine.schema import MODULE_ROOTS, Scalar, family_keyed, schema_of

from .document_support import PROFILE_QOS, QOS, qos
from .schema_support import stated_defaults
from .strategies import (
    LAW_MODULES,
    PROPERTY_SETTINGS,
    documents,
    documents_and_edits,
    opaque_json,
)

PROFILE = Scope(layer="profile", module="deviceSettings")
EDGE = Scope(layer="edge", module="deviceSettings")


class _Row(VcoModel):
    name: str
    size: int = 0
    note: Annotated[str, ServerOwned()] = ""


class _Holder(VcoModel):
    rows: Annotated[list[_Row], KeyField("name"), OwnOrder()] = PydanticField(
        default_factory=list
    )
    mode: Annotated[str, Default("auto")] = "auto"


def test_a_display_default_reads_on_a_profile_only() -> None:
    field = schema_of(FirewallData).field("syslog_forwarding")
    default = field.annotation(Default)
    assert default is not None
    assert default_of(field, Scope(layer="profile")) == default.json
    assert default_of(field, Scope(layer="edge")) is ABSENT


class _PerLayer(VcoModel):
    size: Annotated[int, Default(1, ("edge", "composed")), Default(2, ("profile",))] = 0
    bare: Annotated[int, Default(7, ("edge",))] = 5
    everywhere: Annotated[int, Default(9)] = 0
    dropped: Annotated[int, NoDefault()] = 4


def test_a_field_takes_the_default_of_its_layer() -> None:
    field = schema_of(_PerLayer).field("size")
    assert default_of(field, EDGE) == 1
    assert default_of(field, PROFILE) == 2
    assert default_of(field, Scope()) is ABSENT


def test_a_default_without_layers_applies_on_every_layer() -> None:
    field = schema_of(_PerLayer).field("everywhere")
    assert default_of(field, EDGE) == 9
    assert default_of(field, PROFILE) == 9
    assert default_of(field, Scope()) == 9


def test_a_layer_default_is_absent_on_the_other_layer() -> None:
    field = schema_of(_PerLayer).field("bare")
    assert default_of(field, EDGE) == 7
    assert default_of(field, PROFILE) is ABSENT


def test_no_default_is_absent_on_every_layer() -> None:
    field = schema_of(_PerLayer).field("dropped")
    assert default_of(field, EDGE) is ABSENT
    assert default_of(field, PROFILE) is ABSENT
    assert default_of(field, Scope()) is ABSENT


def test_the_new_item_id_field_of_an_object() -> None:
    cos = schema_of(WanLinkCosEntry)
    assert new_item_id_field(cos) is cos.field("id")
    assert new_item_id_field(schema_of(QosRule)) is None


def test_a_field_without_a_default_has_none() -> None:
    field = schema_of(_Row).field("name")
    assert default_of(field, PROFILE) is ABSENT


def test_a_field_with_only_the_models_default_has_no_layer_default() -> None:
    field = schema_of(_Row).field("size")
    assert layer_default(field, EDGE) is ABSENT
    assert layer_default(field, Scope()) is ABSENT


def test_ecmp_is_readded_on_a_profile_only_here() -> None:
    place = field_place(
        Place(Path((FieldStep("segments"), AtStep(0))), schema_of(DeviceSegment), None),
        schema_of(DeviceSegment).field("ecmp"),
    )
    assert is_readded(place, PROFILE)
    assert not is_readded(place, EDGE)


def test_a_path_in_the_module_table_is_readded_and_owned() -> None:
    fips = Place(
        Path((FieldStep("a"), AtStep(1), FieldStep("fips"))), schema_of(_Row), None
    )
    assert is_readded(fips, EDGE)
    assert not is_readded(fips, Scope(layer="edge", module="QOS"))
    name = Place(
        Path((FieldStep("clientConnector"), FieldStep("name"))), schema_of(_Row), None
    )
    assert is_owned(name, EDGE)
    assert not is_owned(name, Scope(layer="edge"))


def test_a_server_owned_field_is_owned() -> None:
    row = schema_of(_Row)
    place = field_place(Place(Path(), row, None), row.field("note"))
    assert is_owned(place, Scope())


def test_two_spellings_of_an_ipv6_address_are_one() -> None:
    place = Place(Path((FieldStep("x"),)), Scalar((str,)), None)
    assert canon(place, "2001:db8:0:0::1/64", PROFILE) == canon(
        place, "2001:db8::1/64", PROFILE
    )
    assert canon(place, "2001:DB8:0::1", PROFILE) == ipv6_text("2001:DB8:0::1")
    assert canon(place, "not an address", PROFILE) == "not an address"
    assert canon(place, "2001:db8:0:0::1/64", Scope()) == "2001:db8:0:0::1/64"


def test_own_order_reads_the_field() -> None:
    holder = schema_of(_Holder)
    assert own_order(field_place(root_place(holder), holder.field("rows")))
    assert not own_order(field_place(root_place(holder), holder.field("mode")))


def test_normalize_leaves_out_owned_keys_and_defaults() -> None:
    doc: Json = {
        "rows": [{"name": "a", "size": 0, "note": "x"}],
        "mode": "auto",
        "extra": {"k": 1},
    }
    assert normalize(schema_of(_Holder), doc, Scope()) == {
        "rows": [{"name": "a"}],
        "extra": {"k": 1},
    }


def test_normalize_sorts_an_own_order_list_by_key() -> None:
    doc: Json = {"rows": [{"name": "b"}, {"name": "a", "size": 3}]}
    assert normalize(schema_of(_Holder), doc, Scope()) == {
        "rows": [{"name": "a", "size": 3}, {"name": "b"}]
    }


def test_normalize_does_not_change_its_input() -> None:
    doc: Json = {"rows": [{"name": "b", "note": "x"}, {"name": "a"}]}
    before: Json = {"rows": [{"name": "b", "note": "x"}, {"name": "a"}]}
    _ = normalize(schema_of(_Holder), doc, Scope())
    assert doc == before


def test_normalize_leaves_wrongly_shaped_values_as_they_are() -> None:
    doc: Json = {"rows": {"name": "a"}, "mode": ["x"], "extra": [None, 1]}
    assert normalize(schema_of(_Holder), doc, Scope()) == doc
    assert normalize(schema_of(_Holder), [1], Scope()) == [1]


def test_a_key_the_module_table_owns_is_left_out_below_a_value_no_model_holds() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    doc: Json = {
        "clientConnector": {"name": "x", "a": 1},
        "extra": {"deep": [{"clientConnector": {"name": "y", "b": 2}}]},
    }
    assert normalize(root, doc, EDGE) == {
        "clientConnector": {"a": 1},
        "extra": {"deep": [{"clientConnector": {"b": 2}}]},
    }
    assert normalize(root, doc, Scope(layer="edge")) == doc


def test_vco_rewrites_of_device_settings() -> None:
    facts = vco_rewrites("deviceSettings")
    assert set(facts.readded) == {
        ("segments", "*", "ecmp"),
        ("segments", "*", "ospf", "v6Detail"),
        ("segments", "*", "bgp", "v6Detail", "ospf"),
        ("**", "fips"),
    }
    assert facts.server_owned == MODULE_RULES["deviceSettings"].server_owned
    assert facts.ipv6
    assert facts.own_order == ()


def test_the_other_modules_have_no_rewrite_facts() -> None:
    assert {m for m in MODULE_ROOTS if vco_rewrites(m) != NO_REWRITE_FACTS} == {
        "deviceSettings",
        "firewall",
    }
    assert vco_rewrites("firewall").server_owned == (
        ("services", "icmp", "ruleLogicalId"),
    )


def _routes_after_normalizing(route: Json) -> Json:
    doc: Json = {
        "segments": [{"segment": {"segmentId": 0}, "routes": {"nsd": [route]}}]
    }
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    once = normalize(root, doc, scope)
    assert same_json(normalize(root, once, scope), once)
    assert is_dict(once)
    segments = once["segments"]
    assert is_list(segments)
    segment = segments[0]
    assert is_dict(segment)
    routes = segment["routes"]
    assert is_dict(routes)
    return routes["nsd"]


_ROUTE: dict[str, Json] = {
    "nsdLogicalId": "3f2a0000-0000-4000-8000-000000000001",
    "cidrIp": "10.0.0.0",
    "cidrPrefix": "24",
    "netMask": "255.255.255.0",
    "destination": "10.0.0.0",
}


def test_a_default_that_tells_the_variant_apart_is_kept() -> None:
    route = {
        **_ROUTE,
        "nsdType": "dataCenter",
        "nextHop": [],
        "metric": 5,
        "gateway": None,
    }
    kept = _routes_after_normalizing(route)
    assert is_list(kept)
    item = kept[0]
    assert is_dict(item)
    assert item["nextHop"] == []
    assert item["metric"] == 5
    assert item["nsdType"] == "dataCenter"


def test_an_edge_route_still_drops_its_default_metric_and_gateway() -> None:
    route = {**_ROUTE, "nsdType": "nvsViaEdgeService", "metric": 5, "gateway": None}
    kept = _routes_after_normalizing(route)
    assert is_list(kept)
    item = kept[0]
    assert is_dict(item)
    assert "metric" not in item
    assert "gateway" not in item
    assert "nsdType" not in item


def test_a_stated_edge_route_holding_data_center_keys_is_an_edge_route() -> None:
    route: dict[str, Json] = {
        **_ROUTE,
        "nsdType": "nvsViaEdgeService",
        "nextHop": ["10.0.0.1"],
        "gatewayLogicalId": "3f2a0000-0000-4000-8000-000000000002",
        "metric": 5,
        "gateway": None,
    }
    kept = _routes_after_normalizing(route)
    assert is_list(kept)
    item = kept[0]
    assert is_dict(item)
    assert "metric" not in item
    assert "gateway" not in item


def _css_config(config: Json, layer: Layer) -> tuple[Json, Json]:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope(layer, "deviceSettings")
    segment: Json = {"name": "Global Segment", "segmentId": 0}
    doc: Json = {"segments": [{"segment": segment, "css": {"config": config}}]}
    once = normalize(root, doc, scope)
    assert diff(root, doc, once, scope) == ()
    assert same_json(normalize(root, once, scope), once)
    assert is_dict(once)
    segments = once["segments"]
    assert is_list(segments)
    item = segments[0]
    assert is_dict(item)
    css = item["css"]
    assert is_dict(css)
    kept = css["config"]
    assert is_dict(kept)
    return kept, kept["IKEPROP"]


_GENERIC_IKE: list[dict[str, Json]] = [
    {"idProtect": False},
    {"idProtect": False, "PFS": 0},
    {"PFS": 0, "idProtect": False, "DHGroup": 2, "lifeTimeSeconds": 86400},
]


@pytest.mark.parametrize("layer", get_args(Layer.__value__))
@pytest.mark.parametrize("head", [{"encryptionAlgorithm": "AES_128_CBC"}, {}])
def test_a_nested_default_that_tells_the_variant_apart_is_kept_alone(
    head: dict[str, Json], layer: Layer
) -> None:
    forms = [_css_config({**head, "IKEPROP": ike}, layer) for ike in _GENERIC_IKE]
    first, ike = forms[0]
    assert is_dict(ike)
    assert len(ike) == 1
    assert all(same_json(form, first) for form, _ in forms)


@given(
    st.sampled_from(LAW_MODULES).flatmap(
        lambda m: st.tuples(
            st.just(m),
            documents(schema_of(MODULE_ROOTS[m])),
            st.sampled_from(["edge", "profile"]),
        )
    )
)
@PROPERTY_SETTINGS
def test_normalize_is_idempotent(case: tuple[str, Json, Layer]) -> None:
    module, doc, layer = case
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer=layer, module=module)
    once = normalize(root, doc, scope)
    assert same_json(normalize(root, once, scope), once)


@given(
    st.sampled_from(LAW_MODULES),
    opaque_json(),
    st.sampled_from(["edge", "profile"]),
)
@PROPERTY_SETTINGS
def test_normalize_never_raises_on_any_json(
    module: str, doc: Json, layer: Layer
) -> None:
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer=layer, module=module)
    _ = normalize(root, doc, scope)


@given(
    st.sampled_from(LAW_MODULES).flatmap(
        lambda m: st.tuples(st.just(m), documents_and_edits(schema_of(MODULE_ROOTS[m])))
    )
)
@PROPERTY_SETTINGS
def test_normalize_never_raises_on_an_edited_document(
    case: tuple[str, tuple[Json, Json]],
) -> None:
    module, (doc, edited) = case
    root = schema_of(MODULE_ROOTS[module])
    for layer in ("edge", "profile"):
        scope = Scope(layer=layer, module=module)
        _ = normalize(root, doc, scope)
        _ = normalize(root, edited, scope)


@pytest.mark.parametrize("layer", get_args(Layer.__value__))
def test_normalize_drops_a_stated_default(layer: Layer) -> None:
    kept = [
        (scope.module, obj.cls.__name__, wire)
        for scope, obj, wire, default in stated_defaults(layer)
        if normalize(obj, {wire: default}, scope) != {}
        and not family_keyed(obj.by_wire_or_key[wire])
    ]
    assert kept == []


@pytest.mark.parametrize("layer", get_args(Layer.__value__))
def test_normalize_keeps_a_stated_default_its_family_holds_by_presence(
    layer: Layer,
) -> None:
    dropped = [
        (scope.module, obj.cls.__name__, wire)
        for scope, obj, wire, default in stated_defaults(layer)
        if family_keyed(obj.by_wire_or_key[wire])
        and normalize(obj, {wire: default}, scope) == {}
    ]
    assert dropped == []


def _rules(n: int) -> list[dict[str, Json]]:
    return [{"name": f"r{i}", "ruleLogicalId": f"id{i}"} for i in range(n)]


def test_server_owned_matching_does_not_grow_with_rule_count(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rules = ModuleRules(server_owned=(("**", "nowhere"),))
    monkeypatch.setattr(normalize_module, "MODULE_RULES", {"QOS": rules})
    calls = [0]
    matches = normalize_module._matches  # pyright: ignore[reportPrivateUsage]

    def counted(parts: tuple[str | None, ...], pattern: tuple[str, ...]) -> bool:
        calls[0] += 1
        return matches(parts, pattern)

    monkeypatch.setattr(normalize_module, "_matches", counted)
    normalize(QOS, qos(*_rules(10)), PROFILE_QOS)
    normalize_module._owned_at.cache_clear()  # pyright: ignore[reportPrivateUsage]
    calls[0] = 0
    normalize(QOS, qos(*_rules(10)), PROFILE_QOS)
    c10, calls[0] = calls[0], 0
    normalize(QOS, qos(*_rules(500)), PROFILE_QOS)
    assert c10 > 0
    assert calls[0] == 0
    normalize_module._owned_at.cache_clear()  # pyright: ignore[reportPrivateUsage]
    normalize(QOS, qos(*_rules(500)), PROFILE_QOS)
    assert calls[0] == c10
