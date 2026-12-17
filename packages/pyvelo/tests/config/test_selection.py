from pathlib import Path
from typing import Final

import pytest
from execute_helpers import run, u1_applied
from fake_vco import FakeVco
from pyvelo.config.compare import (
    NOT_OURS,
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
)
from pyvelo.config.flatten import FieldPath
from pyvelo.config.guard import Guarded
from pyvelo.config.life import Life
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import Plan
from pyvelo.config.plan_run import Planned, plan_unwritten
from pyvelo.config.selection import (
    EVERYTHING,
    Chosen,
    Named,
    Selection,
    SelectionRefused,
    Verb,
    chosen,
    parse_selection,
)
from pyvelo.config.state_folder import FolderStore
from schedule_documents import DOCS, retiring
from schedule_helpers import SPOKE

D, C, A, H = (
    FieldOutcome.DRIFT,
    FieldOutcome.CONFLICT,
    FieldOutcome.APPLY,
    FieldOutcome.HELD,
)
SPOKE_1: Final = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2: Final = ResourceKey("Edge", "ut1-spoke-2")
STRANGER: Final = ResourceKey("Edge", "stranger")
HUB_1: Final = ResourceKey("Edge", "ut1-hub 1")
ADDRESS: Final = ("vlans", "corp", "address")
LEASE: Final = ("vlans", "guest", "dhcp", "lease")
RULES: Final = ("segments", "Global Segment", "firewall")
RULE: Final = (*RULES, "allow-web")


def change(path: FieldPath, outcome: FieldOutcome) -> FieldChange:
    reason = "held: unreadable" if outcome is H else None
    return FieldChange(path, outcome, "p", "d", "o", reason)


def comparison(
    key: ResourceKey, *changes: FieldChange, action: Action = Action.DRIFT
) -> ResourceComparison:
    reason = NOT_OURS if action is Action.REFUSE else None
    return ResourceComparison(key, action, changes, Life.RECORDED, reason)


PLAN: Final = Plan(
    (
        comparison(
            SPOKE,
            change(ADDRESS, D),
            change(LEASE, C),
            change(("vlans", "corp", "segment"), A),
            change(RULE, D),
            change(("dns",), H),
        ),
        comparison(STRANGER, action=Action.REFUSE),
    )
)


def settle(
    selection: Selection,
    verb: Verb = "rollback",
    plan: Plan = PLAN,
    guarded: tuple[Guarded, ...] = (),
) -> Chosen:
    return chosen(selection, verb=verb, plan=plan, guarded=guarded, documents=DOCS)


def refusal(selection: Selection, verb: Verb = "rollback", plan: Plan = PLAN) -> str:
    with pytest.raises(SelectionRefused) as refused:
        _ = settle(selection, verb, plan)
    return str(refused.value)


def test_a_selection_is_parsed_as_the_report_names_resources_and_fields() -> None:
    words = ["Profile", "ut1-spoke", "vlans.corp.address", "Edge", "ut1-hub 1"]
    assert parse_selection(words) == (Named(SPOKE, ADDRESS), Named(HUB_1))
    assert parse_selection(["Profile", "ut1-spoke", 'segments["Global Segment"]']) == (
        Named(SPOKE, ("segments", "Global Segment")),
    )
    assert parse_selection(["--all"]) == EVERYTHING


@pytest.mark.parametrize(
    ("words", "expected"),
    [
        ([], "refused: name a resource, a field of one, or --all"),
        (["--all", "Edge", "x"], "refused: --all names everything; name no more"),
        (
            ["edge", "x"],
            "refused: 'edge' is not a kind: one of AddressGroup, Profile, Edge",
        ),
        (["Edge"], "refused: Edge names no resource"),
        (["Edge", "x", "a..b"], "refused: not a field path: 'a..b'"),
    ],
)
def test_a_selection_that_cannot_be_parsed_is_refused(
    words: list[str], expected: str
) -> None:
    with pytest.raises(SelectionRefused) as refused:
        _ = parse_selection(words)
    assert str(refused.value) == expected


def test_a_field_takes_what_drifts_or_conflicts_under_it_a_resource_all() -> None:
    assert settle((Named(SPOKE, ("vlans",)),)).fields == {
        SPOKE: frozenset({ADDRESS, LEASE})
    }
    assert settle((Named(SPOKE, LEASE),), "adopt").fields == {SPOKE: frozenset({LEASE})}
    assert settle((Named(SPOKE),)).fields == {
        SPOKE: frozenset({ADDRESS, LEASE, RULE, RULES})
    }


def test_an_ordered_list_item_is_chosen_with_its_list_order() -> None:
    assert settle((Named(SPOKE, RULE),)).fields == {SPOKE: frozenset({RULE, RULES})}


def test_a_path_inside_a_list_item_is_refused_naming_the_item() -> None:
    assert refusal((Named(SPOKE, (*RULE, "action")),)) == (
        'refused: Profile ut1-spoke segments["Global Segment"].firewall.allow-web'
        '.action: part of segments["Global Segment"].firewall.allow-web, which is'
        ' settled whole; name segments["Global Segment"].firewall.allow-web'
    )


def test_a_selection_naming_nothing_to_settle_is_refused_naming_each() -> None:
    selection = (
        Named(SPOKE, ("vlans", "corp", "segment")),
        Named(SPOKE, ("dns", "servers")),
        Named(STRANGER),
        Named(SPOKE_1),
        Named(SPOKE, ADDRESS),
    )
    assert refusal(selection) == (
        "refused: Profile ut1-spoke vlans.corp.segment: no drift or conflict to"
        " rollback\n"
        "refused: Profile ut1-spoke dns.servers: cannot be read: held: unreadable;"
        " nothing to rollback\n"
        f"refused: Edge stranger: {NOT_OURS}; nothing to rollback\n"
        "refused: Edge ut1-spoke-1: no drift or conflict to rollback"
    )


def test_all_takes_every_drift_and_conflict_and_refuses_when_there_is_none() -> None:
    drifted = Plan(PLAN.resources[:1])
    assert settle(EVERYTHING, plan=drifted) == settle((Named(SPOKE),))
    assert refusal(EVERYTHING, "adopt", plan=Plan(())) == (
        "refused: nothing drifted or conflicts; nothing to adopt"
    )


async def guarded_spoke(root: Path) -> Planned:
    fake = FakeVco()
    assert not (await run(fake, DOCS, root, limit=11)).ok
    made = FolderStore(root, "lab").load().ids[SPOKE]
    fake.store.configurations[made]["name"] = "spoke-elsewhere"
    planned = await plan_unwritten(DOCS, fake.client(), root)
    assert isinstance(planned, Planned)
    return planned


async def test_adopting_a_resource_guarded_while_being_built_is_refused(
    tmp_path: Path,
) -> None:
    planned = await guarded_spoke(tmp_path)
    (guard,) = (g for g in planned.held if g.key == SPOKE)
    waiting = [g for g in planned.held if g.needs == SPOKE]
    assert waiting
    assert chosen(
        (Named(SPOKE),),
        verb="rollback",
        plan=planned.plan,
        guarded=planned.held,
        documents=DOCS,
    ) == Chosen({}, (guard,))
    with pytest.raises(SelectionRefused) as refused:
        _ = chosen(
            (Named(SPOKE), Named(waiting[0].key)),
            verb="adopt",
            plan=planned.plan,
            guarded=planned.held,
            documents=DOCS,
        )
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: being built and changed outside the run; roll"
        " it back or undo the edit in the VCO\n"
        f"refused: {waiting[0].key.label}: waits on Profile ut1-spoke, which changed"
        " outside the run; nothing to adopt"
    )


async def test_adopting_a_retired_resource_changed_in_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = FolderStore(state, "lab").load().ids[SPOKE_2]
    (settings,) = (
        row
        for row in fake.store.rows.values()
        if row["configurationId"] == fake.store.stacks[made][0]
        and row["name"] == "deviceSettings"
    )
    settings["data"]["lan"]["networks"][0]["cidrIp"] = "10.2.10.5"
    docs = retiring(DOCS, SPOKE_2)
    report = await plan_unwritten(docs, fake.client(), state)
    assert not isinstance(report, Planned)
    assert report.plan is not None
    selection = (Named(SPOKE_2),)
    with pytest.raises(SelectionRefused) as refused:
        _ = chosen(
            selection, verb="adopt", plan=report.plan, guarded=(), documents=docs
        )
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2: retired; to keep it, restore its file"
    )
    rolled = chosen(
        selection, verb="rollback", plan=report.plan, guarded=(), documents=docs
    )
    assert rolled == Chosen({SPOKE_2: frozenset({ADDRESS})}, ())
