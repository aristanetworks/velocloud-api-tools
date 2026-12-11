from typing import Any, Final

import pytest
import ui_bases
from pyvelo.engine.configuration import Unit, judge_save, plan_configuration
from pyvelo.engine.document import Context
from pyvelo.engine.export import named
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

from .document_support import profile_for

MODULE: Final = "deviceSettings"
ROOT: Final = schema_of(MODULE_ROOTS[MODULE])
EDGE: Final = Scope("edge", MODULE)
NSD: Final = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
GATEWAY: Final = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


def _route(family: str, **edits: Json) -> dict[str, Json]:
    v6 = family == "nsdV6"
    address, prefix, mask = (
        ("2001:db8::", "32", "ffff:ffff::")
        if v6
        else ("192.0.2.0", "24", "255.255.255.0")
    )
    return {
        "nsdType": "nvsViaEdgeService",
        "nsdLogicalId": NSD,
        "gateway": "PRIMARY",
        "cidrIp": address,
        "cidrPrefix": prefix,
        "netMask": mask,
        "destination": address,
        "ipVersion": "IPv6" if v6 else "IPv4",
        "metric": 5,
        "cost": 5,
        "preferred": True,
        "advertise": False,
        **edits,
    }


def _segment(number: int, name: str, **sections: Json) -> dict[str, Any]:
    descriptor = {"segmentId": number, "name": name, "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry(MODULE, descriptor, layer="edge")
    for key, value in sections.items():
        held = entry.get(key)
        if isinstance(held, dict) and isinstance(value, dict):
            held.update(value)
        else:
            entry[key] = value
    return entry


def _module(*segments: dict[str, Any]) -> dict[str, Any]:
    return ui_bases.ui_module(MODULE, list(segments), layer="edge")


def _plan(stored: Json, document: Json) -> Plan:
    return plan_configuration(
        "edge",
        100,
        {MODULE: Unit(MODULE, 10, 5, stored, {})},
        {MODULE: document},
        Facts(),
        Context(EDGE),
    )


@pytest.mark.parametrize("family", ["nsd", "nsdV6"])
@pytest.mark.parametrize("existing", ["collection", "segment", "missing"])
def test_adding_an_nsd_route_is_refused(family: str, existing: str) -> None:
    global_segment = _segment(0, "Global")
    guest = {
        "collection": _segment(2, "Guest", routes={family: []}),
        "segment": _segment(2, "Guest"),
    }.get(existing)
    stored = _module(*([global_segment] if guest is None else [global_segment, guest]))
    route = _route(family)
    edited = _segment(2, "Guest", routes={family: [route]})
    plan = _plan(stored, {"segments": [global_segment, edited]})
    findings = refusals(plan.findings)
    assert len(findings) == 1
    (finding,) = findings
    assert finding.rule == "fixed_list_item_added"
    assert finding.path == Path(
        (
            FieldStep("segments"),
            ItemStep("Guest"),
            FieldStep("routes"),
            FieldStep(family),
        )
    )
    assert NSD in str(finding.data["key"])
    assert "Change the routes configured on the attached NSD" in str(
        finding.data.get("why")
    )
    assert plan.rounds == ()


@pytest.mark.parametrize("family", ["nsd", "nsdV6"])
@pytest.mark.parametrize("operation", ["route", "routes", "kind"])
def test_removing_an_nsd_route_or_changing_its_kind_is_refused(
    family: str, operation: str
) -> None:
    global_segment = _segment(0, "Global")
    route = _route(family)
    stored = _module(global_segment, _segment(2, "Guest", routes={family: [route]}))
    document: Json
    if operation == "routes":
        document = {"segments": {"Guest": {"_op": "replace"}}}
    else:
        changed = {**route, "nsdType": "dataCenter", "gatewayLogicalId": GATEWAY}
        del changed["gateway"]
        del changed["metric"]
        entries: list[Json] = [] if operation == "route" else [changed]
        document = {"segments": {"Guest": {"routes": {family: entries}}}}
    plan = _plan(stored, document)
    findings = refusals(plan.findings)
    assert "fixed_list_item_removed" in {f.rule for f in findings}
    assert all("attached NSD" in str(f.data.get("why")) for f in findings)
    assert plan.rounds == ()


@pytest.mark.parametrize("family", ["nsd", "nsdV6"])
@pytest.mark.parametrize("kind", ["nvsViaEdgeService", "dataCenter"])
def test_an_edge_can_edit_nsd_route_settings_and_read_them_back(
    family: str, kind: str
) -> None:
    route = _route(family)
    if kind == "dataCenter":
        route.update(nsdType=kind, gatewayLogicalId=GATEWAY, nextHop=[])
        del route["gateway"]
        del route["metric"]
    stored = _module(_segment(0, "Global", routes={family: [route]}))
    changed = {**route, "cost": 17, "preferred": False, "advertise": True}
    plan = _plan(stored, {"segments": {"Global": {"routes": {family: [changed]}}}})
    assert refusals(plan.findings) == ()
    assert plan.rounds
    assert plan.ends[MODULE] == _module(
        _segment(0, "Global", routes={family: [changed]})
    )
    saved = plan.ends[MODULE]
    read_back = _plan(saved, named(ROOT, saved, EDGE, profile=profile_for(EDGE)))
    assert refusals(read_back.findings) == ()
    assert read_back.rounds == ()


@pytest.mark.parametrize("family", ["nsd", "nsdV6"])
def test_renaming_a_segment_keeps_its_nsd_route(family: str) -> None:
    route = _route(family)
    home = _segment(0, "Global")
    stored = _module(home, _segment(2, "Guest", routes={family: [route]}))
    renamed = _module(home, _segment(2, "Visitors", routes={family: [route]}))
    assert judge_save("edge", {MODULE: stored}, {MODULE: renamed}) == ()

    no_routes = _module(home, _segment(2, "Visitors"))
    (blocked,) = refusals(judge_save("edge", {MODULE: stored}, {MODULE: no_routes}))
    assert blocked.rule == "fixed_list_item_removed"
    assert blocked.path == Path(
        (
            FieldStep("segments"),
            ItemStep("Visitors"),
            FieldStep("routes"),
            FieldStep(family),
        )
    )


def test_deleting_an_edge_segment_can_drop_its_nsd_routes() -> None:
    global_segment = _segment(0, "Global")
    route = _route("nsd")
    stored = _module(global_segment, _segment(2, "Guest", routes={"nsd": [route]}))
    plan = _plan(stored, {"segments": {"Guest": {"_op": "delete"}}})
    assert refusals(plan.findings) == ()
    assert plan.rounds
    assert plan.ends[MODULE] == _module(global_segment)


@pytest.mark.parametrize("family", ["nsd", "nsdV6"])
@pytest.mark.parametrize(
    ("change", "rule"),
    [
        ("remove", "fixed_list_item_removed"),
        ("metric", "fixed_list_item_changed"),
        ("order", "fixed_list_order"),
    ],
)
def test_every_occurrence_of_a_repeated_nsd_route_is_fixed(
    family: str, change: str, rule: str
) -> None:
    first = _route(family)
    middle = _route(family, gateway="BACKUP0")
    last = _route(family, metric=7)
    stored = _module(_segment(0, "Global", routes={family: [first, middle, last]}))
    edited: list[Json] = [first, middle]
    if change == "metric":
        edited.append({**last, "metric": 9})
    elif change == "order":
        edited = [first, last, middle]
    plan = _plan(stored, {"segments": {"Global": {"routes": {family: edited}}}})
    (finding,) = refusals(plan.findings)
    assert finding.rule == rule
    assert "attached NSD" in str(finding.data.get("why"))
    assert plan.rounds == ()


def test_a_repeated_nsd_route_can_keep_an_edit_to_its_cost() -> None:
    first = _route("nsd")
    last = _route("nsd", metric=7)
    stored = _module(_segment(0, "Global", routes={"nsd": [first, last]}))
    changed = {**last, "cost": 9}
    plan = _plan(
        stored, {"segments": {"Global": {"routes": {"nsd": [first, changed]}}}}
    )
    assert refusals(plan.findings) == ()
    assert plan.rounds
    assert plan.ends[MODULE] == _module(
        _segment(0, "Global", routes={"nsd": [first, changed]})
    )
