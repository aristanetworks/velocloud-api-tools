import random
import re
from typing import Any, Final, cast, override
from uuid import UUID

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.families import FAMILIES
from pyvelo.engine.annotations import UsedOnlyWhen
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, document, target
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.validate import violations

from .ds_typical import (
    allowed_addressing,
    device_settings_cases,
    ds_typical,
    inactive_places,
    nsd_edited,
    nsd_lists,
    selector_case,
    selector_cases,
    stored_sections,
    with_inactive,
)
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    UI_SHARE,
    _drifted,  # pyright: ignore[reportPrivateUsage]
    strip_secrets,
)

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
EDITABLE: Final = ("cost", "preferred", "advertise")
FIXED: Final = frozenset(
    {
        "fixed_list_item_added",
        "fixed_list_item_removed",
        "fixed_list_order",
        "fixed_list_item_changed",
    }
)


def _direct_settings(**section: Json) -> Json:
    return {"segments": [{"segment": {"name": "S0"}, "edgeDirect": section}]}


def test_stored_shape_uses_the_profiles_provider_membership_and_edge_sites() -> None:
    site: Json = {
        "logicalId": "00000000-0000-0000-0000-000000000001",
        "data": {"enabled": True, "linkInternalLogicalId": str(UUID(int=2))},
    }
    inherited: dict[str, Json] = {
        "logicalId": str(UUID(int=10)),
        "config": {"enabled": True},
    }
    profile_only: Json = {"logicalId": str(UUID(int=20)), "config": {"enabled": False}}
    raw_profile = _direct_settings(
        enabled=True, providers=[{**inherited, "sites": [site]}, profile_only]
    )
    profile = stored_sections(DS, raw_profile, "profile")
    edge = _direct_settings(
        enabled=False,
        override=False,
        routeMapsVersion="8",
        providers=[
            {**inherited, "config": {"enabled": False}, "sites": [site]},
            {
                "logicalId": str(UUID(int=40)),
                "config": {"enabled": True},
                "sites": [site],
            },
        ],
    )

    assert profile == _direct_settings(
        enabled=True, providers=[inherited, profile_only]
    )
    assert stored_sections(DS, edge, "edge", profile) == _direct_settings(
        enabled=True,
        override=False,
        routeMapsVersion="8",
        providers=[{**inherited, "sites": [site]}, profile_only],
    )


@pytest.mark.parametrize("profile", [ABSENT, _direct_settings(providers=[])])
def test_a_stored_shape_can_keep_only_the_route_maps_version(
    profile: Value,
) -> None:
    versioned = _direct_settings(
        override=False, providers=[], routeMaps=[{}], routeMapsVersion="9"
    )
    unversioned = _direct_settings(override=False, providers=[])

    assert stored_sections(DS, versioned, "edge", profile) == _direct_settings(
        routeMapsVersion="9"
    )
    assert stored_sections(DS, unversioned, "edge", profile) == {
        "segments": [{"segment": {"name": "S0"}}]
    }


@pytest.mark.parametrize("with_profile", [False, True])
def test_three_way_drift_resolves_provider_membership_after_override_is_cleared(
    *, with_profile: bool
) -> None:
    provider: Json = {"logicalId": str(UUID(int=16)), "config": {"enabled": False}}
    profile = _direct_settings(providers=[provider]) if with_profile else ABSENT
    original = _direct_settings(
        override=True,
        routeMapsVersion="9",
        providers=[{"logicalId": str(UUID(int=16)), "config": {"enabled": True}}],
    )
    context = Context(Scope("edge", "deviceSettings"), profile=profile)

    drifted = _drifted(DS, context, original, random.Random(25))

    assert drifted == (
        _direct_settings(override=False, providers=[provider], routeMapsVersion="9")
        if with_profile
        else _direct_settings(routeMapsVersion="9")
    )


def _scope(layer: Layer) -> Scope:
    return Scope(layer, "deviceSettings")


@given(st.data())
@PROPERTY_SETTINGS
def test_v1_every_drawn_device_settings_value_is_valid(data: st.DataObject) -> None:
    layer, value, sets = data.draw(device_settings_cases(UI_SHARE))
    judged()
    edge = layer == "edge"
    found = violations(DS, value, _scope(layer), sets, stored=ABSENT, complete=edge)
    assert found == ()


@given(st.data())
@PROPERTY_SETTINGS
def test_v1_holds_for_drawn_selectors(data: st.DataObject) -> None:
    case = data.draw(selector_cases(UI_SHARE))
    event("names a member" if case.named else "sentinels only")
    judged()
    modules = case.modules
    found = judge_save(case.kind, modules, modules, case.profile, model=case.model)
    assert found == ()


def test_a_quarter_of_drawn_configurations_name_a_member() -> None:
    drawn = [selector_case(random.Random(seed)) for seed in range(200)]
    assert sum(1 for case in drawn if case.named) >= len(drawn) / 4


def _key(route: Json) -> tuple[Json, ...]:
    assert is_dict(route)
    parts = ("nsdLogicalId", "gatewayLogicalId", "gateway", "cidrIp", "cidrPrefix")
    return tuple(route.get(part) for part in parts)


def _fixed_part(route: Json) -> Json:
    assert is_dict(route)
    return {k: v for k, v in route.items() if k not in EDITABLE}


@given(st.data())
@PROPERTY_SETTINGS
def test_v3_a_document_changes_only_the_editable_fields_of_nsd_routes(
    data: st.DataObject,
) -> None:
    layer, value, sets = data.draw(device_settings_cases(UI_SHARE))
    scope = _scope(layer)
    s = strip_secrets(DS, value)
    t = nsd_edited(data.draw(st.randoms(use_true_random=False)), s)
    judged()
    doc = document(DS, diff(DS, s, t, scope), s, scope)
    got = target(DS, doc, s, ctx=Context(scope))
    before, after = nsd_lists(s), nsd_lists(got)
    assert before.keys() == after.keys()
    event("nsd routes held" if any(before.values()) else "no nsd routes")
    for at, held in before.items():
        now = after[at]
        assert [_key(r) for r in now] == [_key(r) for r in held]
        assert [_fixed_part(r) for r in now] == [_fixed_part(r) for r in held]
    found = violations(DS, got, scope, sets, stored=s)
    assert [v for v in found if v.rule in FIXED] == []


@given(st.data())
@PROPERTY_SETTINGS
def test_v2_an_inactive_field_changes_no_violation(data: st.DataObject) -> None:
    layer, value, sets = data.draw(device_settings_cases(UI_SHARE))
    scope = _scope(layer)
    places = [
        (at, f)
        for at, f in inactive_places(DS, value, scope)
        if (used := f.annotation(UsedOnlyWhen)) is None or not used.section
    ]
    if not places:
        event("no inactive field")
        return
    event("an inactive field changed")
    judged()
    rng = data.draw(st.randoms(use_true_random=False))
    changed = with_inactive(DS, value, rng.choice(places), rng)
    assert is_dict(changed) or is_list(changed)
    assert violations(DS, changed, scope, sets, stored=ABSENT) == violations(
        DS, value, scope, sets, stored=ABSENT
    )


class _ZeroIds(random.Random):
    @override
    def randrange(self, start: int, stop: int | None = None, step: int = 1) -> int:
        if stop is None and start == 2**128:
            return 0
        return super().randrange(start, stop, step)


@pytest.mark.parametrize("seed", range(40))
def test_the_builder_gives_each_bgp_filter_its_own_id(seed: int) -> None:
    value = ds_typical(_ZeroIds(seed), "profile", "edge1000", 2)
    assert is_dict(value)
    held = value.get("segments")
    for entry in held if is_list(held) else []:
        bgp = entry.get("bgp") if is_dict(entry) else None
        filters = bgp.get("filters") if is_dict(bgp) else None
        ids = [f["id"] for f in filters if is_dict(f)] if is_list(filters) else []
        assert len(ids) == len(set(ids))


def _interface_rows(value: Json) -> list[Json]:
    rows = value.get("routedInterfaces") if is_dict(value) else None
    found = list(rows) if is_list(rows) else []
    for row in list(found):
        subs = row.get("subinterfaces") if is_dict(row) else None
        found.extend(subs if is_list(subs) else [])
    return found


def test_drawn_interfaces_run_bfd_only_on_the_global_segment() -> None:
    for seed in range(300):
        rng = random.Random(seed)
        value = ds_typical(rng, "edge", rng.choice(sorted(FAMILIES)), 2)
        for row in _interface_rows(value):
            assert is_dict(row)
            ospf = row.get("ospf")
            if is_dict(ospf) and ospf.get("enableBfd") is True:
                assert row.get("segmentId", -1) in (0, -1), seed


def _loopback_names(value: Json) -> list[str]:
    if is_dict(value):
        return [n for v in value.values() for n in _loopback_names(v)]
    if is_list(value):
        return [n for v in value for n in _loopback_names(v)]
    return [value] if isinstance(value, str) and re.fullmatch(r"LO\d+", value) else []


def test_a_drawn_profile_names_no_loopback() -> None:
    for seed, value in _drawn("profile"):
        assert _loopback_names(value) == [], seed


type Row = dict[str, Any]


def _drawn(layer: Layer) -> list[tuple[int, Row]]:
    found: list[tuple[int, Row]] = []
    for seed in range(300):
        rng = random.Random(seed)
        value = ds_typical(rng, layer, rng.choice(sorted(FAMILIES)), 2)
        found.append((seed, cast("Row", value)))
    return found


def _routed(value: Row) -> list[Row]:
    found: list[Row] = list(value.get("routedInterfaces", []))
    for block in value.get("models", {}).values():
        found.extend(block.get("routedInterfaces", []))
    return found


def _kind(name: str) -> str:
    return name.rstrip("0123456789")


def _type_of(row: Row) -> str:
    return (row.get("addressing") or {}).get("type", "DHCP")


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_drawn_addressing_is_one_the_interface_takes(layer: Layer) -> None:
    checked = 0
    for seed, value in _drawn(layer):
        for row in _routed(value):
            assert _type_of(row) in allowed_addressing(row["name"]), seed
            checked += 1
            for sub in row.get("subinterfaces", []):
                kind = sub.get("subinterfaceType")
                assert _type_of(sub) in allowed_addressing(row["name"], kind), seed
                checked += 1
    assert checked > 1000


def _lags(value: Row) -> list[tuple[Row, dict[str, Row]]]:
    rows = _routed(value)
    by_name = {r["name"]: r for r in rows}
    return [
        (lag, by_name)
        for lag in rows
        if _kind(lag["name"]) == "LAG" and lag.get("slaveInterfaces")
    ]


def test_drawn_lag_members_are_enabled_ports_on_enabled_lags() -> None:
    members = 0
    for seed, value in _drawn("edge"):
        for lag, by_name in _lags(value):
            assert lag.get("disabled") is not True, seed
            for member in lag["slaveInterfaces"]:
                row = by_name[member["name"]]
                assert _kind(row["name"]) in ("GE", "SFP"), seed
                assert row.get("disabled") is not True, seed
                members += 1
    assert members > 20


def test_drawn_lag_members_are_dhcp_slaves_without_subinterfaces() -> None:
    members = 0
    for seed, value in _drawn("edge"):
        for lag, by_name in _lags(value):
            for member in lag["slaveInterfaces"]:
                row = by_name[member["name"]]
                assert _type_of(row) == "DHCP", seed
                assert not row.get("subinterfaces"), seed
                assert row.get("slave") is True, seed
                assert row.get("override") is True, seed
                members += 1
    assert members > 20


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_drawn_slave_rows_are_lag_members(layer: Layer) -> None:
    slaves = 0
    for seed, value in _drawn(layer):
        rows = _routed(value)
        named = {
            m["name"]
            for r in rows
            if _kind(r["name"]) == "LAG"
            for m in r.get("slaveInterfaces") or []
        }
        for row in rows:
            if row.get("slave") is True:
                assert row["name"] in named, seed
                slaves += 1
    assert slaves > 20 or layer == "profile"


def test_drawn_edge_switched_rows_are_overridden() -> None:
    checked = 0
    for seed, value in _drawn("edge"):
        for row in value.get("lan", {}).get("interfaces", []):
            assert row.get("override") is True, seed
            checked += 1
    assert checked > 100
