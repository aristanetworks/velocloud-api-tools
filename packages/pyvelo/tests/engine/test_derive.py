from typing import Any, Final, cast

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.engine.contracts import RowIds, RowPlan, plan_row
from pyvelo.engine.derive import (
    RowKey,
    RowsPlanned,
    client_refs,
    derive,
    key_of_facts,
    new_row,
    plan_rows,
    rows_sent,
)
from pyvelo.engine.facts import Facts, HubServiceFact, SegmentFact, ServiceFact
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, Note
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

from .laws import judged
from .strategies import PROPERTY_SETTINGS

ROOT: Final = schema_of(MODULE_ROOTS["QOS"])
HUB_REF: Final = "deviceSettings:backHaulEdge"
DATA_CENTER: Final = "deviceSettings:dataCenter"
NSD: Final = "deviceSettings:vpn:dataCenter"
WSS: Final = "deviceSettings:wssIntegration"
OTHER: Final = "deviceSettings:somethingElse"
SEGMENT_IDS: Final = (0, 2, 4)
HUBS: Final = tuple(f"a{n}a{n}a{n}a{n}-0000-4000-8000-{n * 12}" for n in "12")
CLOUD: Final = tuple(f"c{n}c{n}c{n}c{n}-0000-4000-8000-{n * 12}" for n in "12")
NSDS: Final = tuple(f"d{n}d{n}d{n}d{n}-0000-4000-8000-{n * 12}" for n in "12")
ROUTES: Final = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction")
CLOUD_ROUTE: Final = "edge2CloudRouteAction"


def key_of(name: str, row: Json) -> RowKey | None:
    if name not in client_refs(ROOT) or not is_dict(row):
        return None
    logical_id, object_id = row.get("logicalId"), row.get("segmentObjectId")
    if not isinstance(logical_id, str) or not isinstance(object_id, int):
        return None
    return RowKey(name, logical_id.lower(), object_id - 500)


def row_of(key: RowKey, serial: int = 0) -> dict[str, Json]:
    return {
        "ref": key.ref,
        "logicalId": key.logical_id,
        "segmentObjectId": key.segment_id + 500,
        "id": serial,
    }


def entry(segment_id: int, rules: list[Any], defaults: list[Any] | None = None) -> Any:
    found: dict[str, Any] = {"segment": {"segmentId": segment_id}, "rules": rules}
    if defaults is not None:
        found["defaults"] = defaults
    return found


def rule(name: str, **actions: Any) -> dict[str, Any]:
    return {"name": name, "action": dict(actions)}


def css(logical_id: str, kind: str = "cloudSecurityService") -> dict[str, Any]:
    return {CLOUD_ROUTE: {"routeCfg": {"type": kind, "logicalId": logical_id}}}


def nsd(logical_id: str) -> dict[str, Any]:
    return {"edge2DataCenterRouteAction": {"routeCfg": {"logicalId": logical_id}}}


def hub(*logical_ids: str) -> dict[str, Any]:
    return {
        "edge2EdgeRouteAction": {
            "routeCfg": {"backhaulEdges": [{"logicalId": i} for i in logical_ids]}
        }
    }


def module(*entries: Any) -> Json:
    return {"segments": list(entries)}


@st.composite
def route_configs(draw: st.DrawFn) -> dict[str, Any]:
    action: dict[str, Any] = {}
    if draw(st.booleans()):
        kind = draw(
            st.sampled_from(
                (
                    "cloudSecurityService",
                    "cloudWebSecurityPolicy",
                    "dataCenter",
                    "wssIntegration",
                    "edge",
                )
            )
        )
        logical_id = draw(st.sampled_from((*CLOUD, "", None)))
        action[CLOUD_ROUTE] = {"routeCfg": {"type": kind, "logicalId": logical_id}}
    if draw(st.booleans()):
        logical_id = draw(st.sampled_from((*NSDS, None)))
        action["edge2DataCenterRouteAction"] = {"routeCfg": {"logicalId": logical_id}}
    if draw(st.booleans()):
        which = draw(st.sampled_from(("edge2EdgeRouteAction", CLOUD_ROUTE)))
        entries = [
            {"logicalId": draw(st.sampled_from(HUBS))}
            for _ in range(draw(st.integers(0, 2)))
        ]
        held = action.setdefault(which, {"routeCfg": {}})
        held["routeCfg"]["backhaulEdges"] = entries
    return action


@st.composite
def qos_values(draw: st.DrawFn) -> Json:
    ids = draw(st.lists(st.sampled_from(SEGMENT_IDS), unique=True, max_size=3))
    found: list[Any] = []
    for segment_id in ids:
        rules = [
            rule(f"r{n}", **draw(route_configs()))
            for n in range(draw(st.integers(0, 3)))
        ]
        defaults = (
            [
                rule(f"d{n}", **draw(route_configs()))
                for n in range(draw(st.integers(0, 2)))
            ]
            if draw(st.booleans())
            else None
        )
        found.append(entry(segment_id, rules, defaults))
    return module(*found)


@PROPERTY_SETTINGS
@given(qos_values())
def test_e1_derive_reads_the_value_alone(value: Json) -> None:
    judged()
    before = copy_json(value)
    keys = derive(ROOT, value)
    assert keys == derive(ROOT, copy_json(value))
    assert same_json(value, before)
    assert not keys - derive(ROOT, copy_json(value))
    planned = plan_rows(ROOT, value, copy_json(value), {}, key_of)
    assert (planned.added, planned.removed) == (frozenset(), frozenset())


@st.composite
def row_cases(
    draw: st.DrawFn,
) -> tuple[Json, Json, dict[str, Json]]:
    read, payload = draw(qos_values()), draw(qos_values())
    rows: dict[str, list[Json]] = {}
    serial = 0
    for key in sorted(derive(ROOT, read)):
        for _ in range(draw(st.integers(0, 2))):
            serial += 1
            rows.setdefault(key.ref, []).append(row_of(key, serial))
    orphans = draw(
        st.lists(
            st.builds(
                RowKey,
                st.sampled_from((HUB_REF, DATA_CENTER, NSD)),
                st.sampled_from((*HUBS, *CLOUD, *NSDS)),
                st.sampled_from(SEGMENT_IDS),
            ),
            max_size=3,
        )
    )
    for key in orphans:
        serial += 1
        rows.setdefault(key.ref, []).append(row_of(key, serial))
    for name in (WSS, OTHER):
        for _ in range(draw(st.integers(0, 2))):
            serial += 1
            rows.setdefault(name, []).append(
                {"ref": name, "logicalId": f"x{serial}", "id": serial}
            )
    names = draw(st.permutations(sorted(rows)))
    return read, payload, {name: rows[name] for name in names}


def _keys_held(rows: dict[str, Json]) -> list[RowKey]:
    found: list[RowKey] = []
    for name, held in rows.items():
        for each in held if is_list(held) else [held]:
            key = key_of(name, each)
            if key is not None:
                found.append(key)
    return found


def _others(rows: dict[str, Json]) -> list[tuple[str, Json]]:
    return [
        (name, each)
        for name, held in rows.items()
        if name not in client_refs(ROOT)
        for each in (held if is_list(held) else [held])
    ]


@PROPERTY_SETTINGS
@given(row_cases())
def test_e2_rows_sent_are_the_rows_read_with_the_derived_difference_applied(
    case: tuple[Json, Json, dict[str, Json]],
) -> None:
    read, payload, rows_read = case
    judged()
    planned = plan_rows(ROOT, read, payload, rows_read, key_of)
    assert planned.added == derive(ROOT, payload) - derive(ROOT, read)
    assert planned.removed == derive(ROOT, read) - derive(ROOT, payload)
    built: list[RowKey] = []

    def build(key: RowKey) -> Json:
        built.append(key)
        return {**row_of(key, -1), "built": True}

    result = rows_sent(rows_read, planned, key_of, build)
    sent = result.rows
    held = set(_keys_held(rows_read))
    assert set(_keys_held(sent)) == (held - planned.removed) | planned.added
    assert built == sorted(planned.added - held)
    assert _others(sent) == _others(rows_read)
    assert not (set(sent) - set(rows_read) - {k.ref for k in planned.added})
    kept = [
        each
        for name, rows in rows_read.items()
        for each in (rows if is_list(rows) else [rows])
        if key_of(name, each) not in planned.removed
    ]
    sent_old = [
        each
        for rows in sent.values()
        for each in (rows if is_list(rows) else [rows])
        if not (is_dict(each) and each.get("built"))
    ]
    assert sorted(map(str, kept)) == sorted(map(str, sent_old))
    dropped = [
        (key, each)
        for name, rows in rows_read.items()
        for each in (rows if is_list(rows) else [rows])
        if (key := key_of(name, each)) in planned.removed
    ]
    assert result.dropped == tuple(dropped)
    disagreeing = (derive(ROOT, read) ^ held) - planned.added - planned.removed
    assert sorted(planned.findings, key=lambda n: n.names) == sorted(
        (
            Note(Path(()), "ref_row_disagrees", (k.ref, k.logical_id))
            for k in disagreeing
        ),
        key=lambda n: n.names,
    )
    event(f"findings: {len(planned.findings)}")


def test_a_css_rule_gives_a_data_center_key_in_its_segment() -> None:
    value = module(entry(2, [rule("a", **css(CLOUD[0]))]))
    assert derive(ROOT, value) == {RowKey(DATA_CENTER, CLOUD[0], 2)}


@pytest.mark.parametrize("kind", ["cloudWebSecurityPolicy", "dataCenter"])
def test_the_other_cloud_types_give_a_data_center_key_too(kind: str) -> None:
    value = module(entry(0, [rule("a", **css(CLOUD[0], kind))]))
    assert derive(ROOT, value) == {RowKey(DATA_CENTER, CLOUD[0], 0)}


def test_an_nsd_rule_gives_a_vpn_data_center_key_in_its_segment() -> None:
    value = module(entry(4, [rule("a", **nsd(NSDS[0]))]))
    assert derive(ROOT, value) == {RowKey(NSD, NSDS[0], 4)}


def test_a_logical_id_is_a_lower_case_key() -> None:
    value = module(entry(0, [rule("a", **css(CLOUD[0].upper()))]))
    assert derive(ROOT, value) == {RowKey(DATA_CENTER, CLOUD[0], 0)}


def test_a_web_security_rule_gives_no_key() -> None:
    value = module(entry(0, [rule("a", **css(CLOUD[0], "wssIntegration"))]))
    assert derive(ROOT, value) == frozenset()


def test_a_route_config_of_type_edge_with_no_entries_gives_no_key() -> None:
    action = {CLOUD_ROUTE: {"routeCfg": {"type": "edge", "backhaulEdges": []}}}
    assert derive(ROOT, module(entry(0, [rule("a", **action)]))) == frozenset()


def test_a_route_config_with_no_logical_id_gives_no_key() -> None:
    action = {CLOUD_ROUTE: {"routeCfg": {"type": "dataCenter", "logicalId": ""}}}
    assert derive(ROOT, module(entry(0, [rule("a", **action)]))) == frozenset()


def test_a_hub_entry_gives_a_back_haul_edge_key() -> None:
    value = module(entry(2, [rule("a", **hub(HUBS[0], HUBS[1]))]))
    assert derive(ROOT, value) == {
        RowKey(HUB_REF, HUBS[0], 2),
        RowKey(HUB_REF, HUBS[1], 2),
    }


def test_a_default_rule_gives_keys_as_a_rule_does() -> None:
    value = module(entry(0, [], [rule("d", **css(CLOUD[1]), **nsd(NSDS[1]))]))
    assert derive(ROOT, value) == {
        RowKey(DATA_CENTER, CLOUD[1], 0),
        RowKey(NSD, NSDS[1], 0),
    }


def test_the_same_service_in_two_segments_is_two_keys() -> None:
    rules = [rule("a", **css(CLOUD[0]))]
    value = module(entry(0, rules), entry(2, rules))
    assert len(derive(ROOT, value)) == 2


def test_a_value_with_no_segments_gives_no_key() -> None:
    assert derive(ROOT, {}) == frozenset()
    assert derive(ROOT, {"segments": [{"rules": []}]}) == frozenset()


def planned(read: Json, payload: Json, rows: dict[str, Json] | None = None) -> Any:
    return plan_rows(ROOT, read, payload, rows or {}, key_of)


def test_a_target_changed_from_a_to_b_is_a_remove_of_a_and_an_add_of_b() -> None:
    read = module(entry(0, [rule("a", **css(CLOUD[0]))]))
    payload = module(entry(0, [rule("a", **css(CLOUD[1]))]))
    rows: dict[str, Json] = {DATA_CENTER: [row_of(RowKey(DATA_CENTER, CLOUD[0], 0))]}
    found = planned(read, payload, rows)
    assert found.added == {RowKey(DATA_CENTER, CLOUD[1], 0)}
    assert found.removed == {RowKey(DATA_CENTER, CLOUD[0], 0)}
    sent = rows_sent(rows, found, key_of, lambda key: row_of(key, 9)).rows
    assert sent == {DATA_CENTER: [row_of(RowKey(DATA_CENTER, CLOUD[1], 0), 9)]}


def test_the_row_of_a_target_another_rule_holds_stays() -> None:
    both = [rule("a", **css(CLOUD[0])), rule("b", **css(CLOUD[0]))]
    read = module(entry(0, both))
    payload = module(entry(0, [rule("a", **css(CLOUD[1])), both[1]]))
    old = row_of(RowKey(DATA_CENTER, CLOUD[0], 0))
    found = planned(read, payload, {DATA_CENTER: [old]})
    assert found.removed == frozenset()
    sent = rows_sent(
        {DATA_CENTER: [old]}, found, key_of, lambda key: row_of(key, 9)
    ).rows
    assert sent[DATA_CENTER] == [old, row_of(RowKey(DATA_CENTER, CLOUD[1], 0), 9)]


def test_removing_the_last_rule_of_a_key_read_twice_removes_both_rows() -> None:
    key = RowKey(DATA_CENTER, CLOUD[0], 0)
    rows: dict[str, Json] = {
        DATA_CENTER: [row_of(key, 1), row_of(key, 2)],
        WSS: [{"logicalId": "w"}],
    }
    read = module(entry(0, [rule("a", **css(CLOUD[0])), rule("b", **css(CLOUD[0]))]))
    both_gone = planned(read, module(entry(0, [])), rows)
    sent = rows_sent(rows, both_gone, key_of, lambda _: {}).rows
    assert sent == {WSS: [{"logicalId": "w"}]}
    one_gone = planned(read, module(entry(0, [rule("b", **css(CLOUD[0]))])), rows)
    assert rows_sent(rows, one_gone, key_of, lambda _: {}).rows == rows


def test_a_row_held_alone_as_an_object_is_removed_and_listed_when_added() -> None:
    key = RowKey(HUB_REF, HUBS[0], 0)
    rows: dict[str, Json] = {HUB_REF: row_of(key, 1)}
    read = module(entry(0, [rule("a", **hub(HUBS[0]))]))
    gone = planned(read, module(entry(0, [])), rows)
    assert rows_sent(rows, gone, key_of, lambda _: {}).rows == {}
    again = planned(module(entry(0, [])), read, {})
    sent = rows_sent({}, again, key_of, lambda k: row_of(k, 3)).rows
    assert sent == {HUB_REF: [row_of(key, 3)]}


def test_an_orphan_row_of_an_added_key_is_not_built_again() -> None:
    key = RowKey(NSD, NSDS[0], 2)
    rows: dict[str, Json] = {NSD: [row_of(key, 1)]}
    found = planned(
        module(entry(2, [])), module(entry(2, [rule("a", **nsd(NSDS[0]))])), rows
    )
    assert found.added == {key}
    assert rows_sent(rows, found, key_of, lambda _: {"built": True}).rows == rows


def test_a_disagreeing_module_edited_elsewhere_keeps_its_rows_and_is_listed() -> None:
    held = RowKey(DATA_CENTER, CLOUD[0], 0)
    orphan = RowKey(NSD, NSDS[0], 0)
    read = module(entry(0, [rule("a", **css(CLOUD[0]), **hub(HUBS[0]))]))
    payload = module(entry(0, [rule("a", **css(CLOUD[0]), **hub(HUBS[0]))]))
    rows: dict[str, Json] = {NSD: [row_of(orphan, 1)]}
    found = planned(read, payload, rows)
    assert (found.added, found.removed) == (frozenset(), frozenset())
    assert {n.names for n in found.findings} == {
        (held.ref, held.logical_id),
        (HUB_REF, HUBS[0]),
        (orphan.ref, orphan.logical_id),
    }
    assert len(found.findings) == 3
    assert rows_sent(rows, found, key_of, lambda _: {"built": True}).rows == rows


def test_a_disagreement_the_edit_touches_is_not_listed() -> None:
    key = RowKey(DATA_CENTER, CLOUD[0], 0)
    read = module(entry(0, [rule("a", **css(CLOUD[0]))]))
    found = planned(read, module(entry(0, [])), {})
    assert found.findings == ()
    assert found.removed == {key}


def test_a_row_of_a_name_no_one_declares_is_sent_as_read() -> None:
    rows: dict[str, Json] = {WSS: {"logicalId": "w"}, OTHER: [{"logicalId": "o"}]}
    found = planned(
        module(entry(0, [])), module(entry(0, [rule("a", **css(CLOUD[0]))])), rows
    )
    sent = rows_sent(rows, found, key_of, lambda key: row_of(key, 1)).rows
    assert sent[WSS] == rows[WSS]
    assert sent[OTHER] == rows[OTHER]
    assert set(sent) == {WSS, OTHER, DATA_CENTER}


def test_rows_sent_reads_each_row_once_and_names_the_dropped_rows() -> None:
    count = 2000
    keys = [RowKey(DATA_CENTER, f"{n:032x}", 0) for n in range(count)]
    rows: dict[str, Json] = {
        DATA_CENTER: [row_of(key, n) for n, key in enumerate(keys)]
    }
    removed = frozenset(keys[::2])
    added = frozenset(RowKey(DATA_CENTER, f"a{n:031x}", 0) for n in range(count))
    calls: list[str] = []

    def counted(name: str, row: Json) -> RowKey | None:
        calls.append(name)
        return key_of(name, row)

    result = rows_sent(rows, RowsPlanned(added, removed, ()), counted, row_of)
    assert len(calls) == count
    assert [key for key, _ in result.dropped] == keys[::2]
    held = rows[DATA_CENTER]
    assert isinstance(held, list)
    assert [row for _, row in result.dropped] == held[::2]
    assert len(cast("list[Json]", result.rows[DATA_CENTER])) == count // 2 + count


def test_the_client_refs_are_the_three_names_of_the_qos_module() -> None:
    assert client_refs(ROOT) == {HUB_REF, DATA_CENTER, NSD}
    assert client_refs(schema_of(MODULE_ROOTS["firewall"])) == frozenset()


def test_a_note_names_the_ref_and_the_logical_id() -> None:
    found: RowsPlanned = planned(
        module(entry(0, [rule("a", **nsd(NSDS[1]))])),
        module(entry(0, [rule("a", **nsd(NSDS[1]))])),
    )
    assert found.findings == (Note(Path(()), "ref_row_disagrees", (NSD, NSDS[1])),)


DS: Final = "deviceSettings"
DS_ROOT: Final = schema_of(MODULE_ROOTS[DS])
PRIMARY: Final = "deviceSettings:dns:primaryProvider"
CSS: Final = "deviceSettings:css:provider"
SEGMENT_REF: Final = "deviceSettings:segment"
VNF: Final = "deviceSettings:vnfs:edge"
GLOBAL: Final = "Global Segment"
SEGMENT_LOGICAL: Final = "5e5e5e5e-0000-4000-8000-000000000000"
DNS_SERVICE: Final = "d1d1d1d1-0000-4000-8000-111111111111"
AUTH_SERVICE: Final = "a1a1a1a1-0000-4000-8000-111111111111"
FACTS: Final = Facts(
    segments={0: SegmentFact(501, GLOBAL, SEGMENT_LOGICAL)},
    services={
        DNS_SERVICE.upper(): ServiceFact(701, "dns"),
        AUTH_SERVICE: ServiceFact(702, "authentication"),
    },
    hub_services={
        (501, HUBS[0]): HubServiceFact(901, HUBS[1], "edge", "hub-1"),
    },
)
IDS: Final = RowIds(100, 10)
SEGMENT_ROW: Final[Json] = {
    "ref": SEGMENT_REF,
    "enterpriseObjectId": 501,
    "data": {"segmentId": 0},
}

SEGMENTS_READ: Final[dict[str, Json]] = {SEGMENT_REF: [SEGMENT_ROW]}


def ds_raw(**primary: Any) -> Json:
    dns: dict[str, Any] = {
        "primaryProvider": {"ref": PRIMARY, **primary},
        "backupProvider": {"ref": "deviceSettings:dns:backupProvider"},
        "privateProviders": {},
        "override": True,
    }
    segment = {"segmentId": 0, "name": GLOBAL, "segmentLogicalId": SEGMENT_LOGICAL}
    found: dict[str, Any] = {"segments": [{"segment": segment, "dns": dns}]}
    return found


def dns_doc(**fields: Any) -> Json:
    return {"segments": {GLOBAL: {"dns": fields}}}


def provider_row(service: str = DNS_SERVICE, serial: int = 1) -> dict[str, Json]:
    return {
        "id": serial,
        "ref": PRIMARY,
        "logicalId": service,
        "enterpriseObjectId": 701,
        "segmentObjectId": 501,
    }


def plan_ds(
    document: Json, refs: dict[str, Json], *, layer: Layer = "profile"
) -> RowPlan:
    return plan_row(
        DS,
        ds_raw(),
        document,
        Context(scope=Scope(layer, DS)),
        refs=refs,
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )


def test_a_new_provider_adds_its_row() -> None:
    plan = plan_ds(dns_doc(primaryProvider={"service": DNS_SERVICE}), SEGMENTS_READ)
    assert plan.rows.added == {RowKey(PRIMARY, DNS_SERVICE, 0)}
    assert plan.refs == {
        SEGMENT_REF: [SEGMENT_ROW],
        PRIMARY: [
            {
                "configurationId": 100,
                "moduleId": 10,
                "enterpriseObjectId": 701,
                "ref": PRIMARY,
                "segmentObjectId": 501,
            }
        ],
    }
    assert plan.findings == ()


def test_a_removed_provider_loses_its_row() -> None:
    old = provider_row()
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], PRIMARY: [old]}
    plan = plan_ds(dns_doc(primaryProvider={"service": None}), refs)
    assert plan.rows.removed == {RowKey(PRIMARY, DNS_SERVICE, 0)}
    assert plan.refs == {SEGMENT_REF: [SEGMENT_ROW]}
    assert plan.dropped == ((RowKey(PRIMARY, DNS_SERVICE, 0), old),)


def test_a_row_read_is_not_added_twice() -> None:
    old = provider_row()
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], PRIMARY: [old]}
    document = dns_doc(primaryProvider={"service": DNS_SERVICE}, sourceInterface="x")
    plan = plan_ds(document, refs)
    assert plan.changed
    assert (plan.rows.added, plan.rows.removed) == (frozenset(), frozenset())
    assert plan.refs == refs
    held = derive(DS_ROOT, ds_raw(), "profile")
    sent = rows_sent(
        refs,
        RowsPlanned(frozenset({RowKey(PRIMARY, DNS_SERVICE, 0)}), frozenset(), ()),
        key_of_facts(FACTS),
        lambda _: {"built": True},
    )
    assert sent.rows == refs
    assert sent.built == ()
    assert held == {RowKey(SEGMENT_REF, "0", 0)}


def test_rows_that_disagree_as_read_are_warned_and_kept() -> None:
    orphan: Json = {"ref": CSS, "logicalId": DNS_SERVICE, "segmentObjectId": 501}
    refs: dict[str, Json] = {
        SEGMENT_REF: [SEGMENT_ROW],
        PRIMARY: [provider_row(), provider_row(serial=2)],
        CSS: [orphan],
    }
    plan = plan_ds(dns_doc(sourceInterface="x"), refs)
    assert plan.findings == (
        Finding(
            Path(()),
            Path(()),
            "ref_row_disagrees",
            "warning",
            {"names": [CSS, DNS_SERVICE]},
        ),
        Finding(
            Path(()),
            Path(()),
            "rows_repeated",
            "warning",
            {"ref": PRIMARY, "logical_id": DNS_SERVICE},
        ),
    )
    assert plan.refs == refs


def test_an_unedited_module_sends_no_refs() -> None:
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], PRIMARY: [provider_row()]}
    plan = plan_ds(dns_doc(primaryProvider={"service": DNS_SERVICE}), refs)
    assert not plan.changed
    assert plan.refs is None
    qos = module(entry(0, [rule("a", **css(CLOUD[0]))]))
    edited: Json = {"segments": {GLOBAL: {}}}
    found = plan_row(
        "QOS",
        qos,
        edited,
        Context(scope=Scope("profile", "QOS")),
        refs={},
        facts=FACTS,
        ids=IDS,
    )
    assert found.refs is None


def test_device_settings_send_refs_always() -> None:
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], PRIMARY: [provider_row()]}
    plan = plan_ds(dns_doc(sourceInterface="x"), refs)
    assert plan.changed
    assert (plan.rows.added, plan.rows.removed) == (frozenset(), frozenset())
    assert plan.refs == refs
    assert plan.refs is not refs


def test_append_only_rows_are_never_sent() -> None:
    vnf: Json = [{"ref": VNF, "logicalId": "v", "segmentObjectId": 501}]
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], VNF: vnf}
    plan = plan_ds(dns_doc(primaryProvider={"service": DNS_SERVICE}), refs)
    assert plan.refs is not None
    assert VNF not in plan.refs
    assert set(plan.refs) == {SEGMENT_REF, PRIMARY}


def test_an_unknown_service_is_refused() -> None:
    unknown = "e1e1e1e1-0000-4000-8000-111111111111"
    plan = plan_ds(dns_doc(primaryProvider={"service": unknown}), SEGMENTS_READ)
    assert plan.refs is None
    assert plan.findings == (
        Finding(
            Path(()),
            Path(()),
            "unknown_referent",
            "refusal",
            {"ref": PRIMARY, "value": unknown},
        ),
    )
    wrong = plan_ds(dns_doc(primaryProvider={"service": AUTH_SERVICE}), SEGMENTS_READ)
    assert wrong.findings == (
        Finding(
            Path(()),
            Path(()),
            "wrong_service_type",
            "refusal",
            {"wanted": "dns", "found": "authentication"},
        ),
    )


AUTH: Final = "deviceSettings:authentication"
AUTH_ROW: Final[Json] = {
    "configurationId": 100,
    "moduleId": 10,
    "enterpriseObjectId": 702,
    "ref": AUTH,
    "segmentObjectId": 501,
}


def _global_segment(plan: RowPlan) -> dict[str, Json]:
    payload = cast("dict[str, Any]", plan.payload)
    return payload["segments"][0]


def _with_authentication(raw: Json, authentication: Json) -> Json:
    found = cast("dict[str, Any]", copy_json(raw))
    found["segments"][0]["authentication"] = authentication
    return found


def test_an_edge_authentication_writes_its_flag_and_its_service_row() -> None:
    document: Json = {
        "segments": {GLOBAL: {"authentication": {"service": AUTH_SERVICE}}}
    }
    profile = _with_authentication(ds_raw(), {"ref": AUTH, "sourceInterface": ""})
    plan = plan_row(
        DS,
        ds_raw(),
        document,
        Context(scope=Scope("edge", DS), profile=profile),
        refs=SEGMENTS_READ,
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )
    assert plan.findings == ()
    assert _global_segment(plan)["authentication"] == {
        "ref": AUTH,
        "override": True,
        "sourceInterface": "",
    }
    assert plan.rows.added == {RowKey(AUTH, AUTH_SERVICE, 0)}
    assert plan.refs == {SEGMENT_REF: [SEGMENT_ROW], AUTH: [AUTH_ROW]}


def test_an_edge_authentication_removed_inherits_and_drops_its_row() -> None:
    old: Json = {**AUTH_ROW, "id": 3, "logicalId": AUTH_SERVICE}
    stored = _with_authentication(
        ds_raw(), {"ref": AUTH, "override": True, "sourceInterface": ""}
    )
    plan = plan_row(
        DS,
        stored,
        {"segments": {GLOBAL: {"authentication": None}}},
        Context(scope=Scope("edge", DS)),
        refs={SEGMENT_REF: [SEGMENT_ROW], AUTH: [old]},
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )
    assert "authentication" not in _global_segment(plan)
    assert plan.rows.removed == {RowKey(AUTH, AUTH_SERVICE, 0)}
    assert plan.refs == {SEGMENT_REF: [SEGMENT_ROW]}


def test_an_edge_authentication_over_a_profile_without_one_blanks_its_source() -> None:
    plan = plan_row(
        DS,
        ds_raw(),
        {"segments": {GLOBAL: {"authentication": {"service": AUTH_SERVICE}}}},
        Context(scope=Scope("edge", DS), profile=ds_raw()),
        refs=SEGMENTS_READ,
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )
    assert plan.findings == ()
    assert _global_segment(plan)["authentication"] == {
        "ref": AUTH,
        "override": True,
        "sourceInterface": "",
    }


def test_a_profile_authentication_blanks_its_source_by_default() -> None:
    plan = plan_row(
        DS,
        ds_raw(),
        {"segments": {GLOBAL: {"authentication": {"service": AUTH_SERVICE}}}},
        Context(scope=Scope("profile", DS)),
        refs=SEGMENTS_READ,
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )
    assert plan.findings == ()
    assert _global_segment(plan)["authentication"] == {
        "ref": AUTH,
        "sourceInterface": "",
    }


def test_a_flagless_stored_edge_authentication_runs_local() -> None:
    old: Json = {**AUTH_ROW, "id": 3, "logicalId": AUTH_SERVICE}
    stored = _with_authentication(ds_raw(), {"ref": AUTH, "sourceInterface": ""})
    plan = plan_row(
        DS,
        stored,
        {"ntp": {"enabled": True}},
        Context(scope=Scope("edge", DS), profile=ds_raw()),
        refs={SEGMENT_REF: [SEGMENT_ROW], AUTH: [old]},
        facts=FACTS,
        send_refs=True,
        ids=IDS,
    )
    assert plan.repairs == ()
    assert plan.rows.removed == set()
    assert _global_segment(plan)["authentication"] == {
        "ref": AUTH,
        "sourceInterface": "",
    }


def test_a_service_ref_naming_another_kind_is_refused_and_plans_no_row() -> None:
    wrong = "deviceSettings:segment:netflowFilters"
    read = ds_raw()
    kept = cast("dict[str, Any]", copy_json(read))
    kept["segments"][0]["authentication"] = {"ref": wrong, "service": AUTH_SERVICE}
    planned = plan_rows(DS_ROOT, read, kept, {}, lambda _name, _row: None)
    assert planned.added == planned.removed == frozenset()
    assert [(f.rule, f.severity) for f in planned.refused] == [
        ("service_ref_kind", "refusal")
    ]
    assert planned.refused[0].data["named"] == wrong
    unchanged = plan_rows(DS_ROOT, kept, kept, {}, lambda _name, _row: None)
    assert unchanged.refused == ()


def test_a_service_ref_naming_another_kind_is_refused_by_the_plan() -> None:
    document: Json = {
        "segments": {
            GLOBAL: {
                "authentication": {
                    "ref": "deviceSettings:segment:netflowFilters",
                    "service": AUTH_SERVICE,
                }
            }
        }
    }
    plan = plan_ds(document, SEGMENTS_READ)
    assert "service_ref_kind" in {f.rule for f in plan.findings}


def test_a_row_in_a_segment_the_facts_lack_is_refused() -> None:
    found = new_row(RowKey(PRIMARY, DNS_SERVICE, 7), 100, 10, FACTS)
    assert found == Finding(
        Path(()), Path(()), "unknown_referent", "refusal", {"ref": PRIMARY, "value": 7}
    )


def test_a_hub_row_names_its_hub_service() -> None:
    assert new_row(RowKey(HUB_REF, HUBS[1], 0), 100, None, FACTS) == {
        "configurationId": 100,
        "enterpriseObjectId": 901,
        "ref": HUB_REF,
        "segmentObjectId": 501,
    }
    assert new_row(RowKey(HUB_REF, HUBS[0], 0), 100, None, FACTS) == Finding(
        Path(()),
        Path(()),
        "hub_service_missing",
        "refusal",
        {"hub": HUBS[0], "segment": GLOBAL},
    )


def test_a_profile_segment_has_a_segment_row_and_an_edge_segment_none() -> None:
    assert derive(DS_ROOT, ds_raw(), "profile") == {RowKey(SEGMENT_REF, "0", 0)}
    assert derive(DS_ROOT, ds_raw(), "edge") == frozenset()
    assert new_row(RowKey(SEGMENT_REF, "0", 0), 100, 10, FACTS) == {
        "configurationId": 100,
        "moduleId": 10,
        "enterpriseObjectId": 501,
        "ref": SEGMENT_REF,
    }
    key_of = key_of_facts(FACTS)
    assert key_of(SEGMENT_REF, SEGMENT_ROW) == RowKey(SEGMENT_REF, "0", 0)
    assert key_of(PRIMARY, provider_row()) == RowKey(PRIMARY, DNS_SERVICE, 0)


def test_a_provider_named_by_its_stub_takes_the_stubs_name() -> None:
    value = ds_raw(service=DNS_SERVICE)
    segment = cast("dict[str, Any]", value)["segments"][0]
    segment["dns"]["primaryProvider"]["ref"] = "deviceSettings:dns:privateProviders"
    assert RowKey("deviceSettings:dns:privateProviders", DNS_SERVICE, 0) in derive(
        DS_ROOT, value, "edge"
    )


def test_a_provider_read_from_its_row_is_sent_without_its_field() -> None:
    refs: dict[str, Json] = {SEGMENT_REF: [SEGMENT_ROW], PRIMARY: [provider_row()]}
    plan = plan_ds(dns_doc(sourceInterface="x"), refs)
    sent = cast("dict[str, Any]", plan.payload)["segments"][0]["dns"]
    assert sent["primaryProvider"] == {"ref": PRIMARY}


@pytest.mark.parametrize("number", ["2", 2.0])
def test_ref_rows_in_a_text_id_segment_keep_the_segment(number: Json) -> None:
    rules = [rule("a", **css(CLOUD[0]))]
    held = entry(2, rules)
    held["segment"]["segmentId"] = number
    found = derive(ROOT, module(held))
    assert found
    assert found == derive(ROOT, module(entry(2, rules)))


@pytest.mark.parametrize("number", [2, "2", 2.0])
def test_a_segment_entry_keys_its_own_row_by_number_whatever_its_form(
    number: Json,
) -> None:
    value = cast("dict[str, Any]", ds_raw())
    value["segments"][0]["segment"]["segmentId"] = number
    row: Json = {
        "ref": SEGMENT_REF,
        "enterpriseObjectId": 502,
        "data": {"segmentId": number},
    }
    expected = RowKey(SEGMENT_REF, "2", 2)
    assert derive(DS_ROOT, value, "profile") == {expected}
    assert key_of_facts(FACTS)(SEGMENT_REF, row) == expected
