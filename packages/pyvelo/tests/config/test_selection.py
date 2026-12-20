from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    edit_corp_address,
    first_network,
    stopped_while_building_spoke,
    u1_applied,
)
from fake_vco_ui import ui_rename_profile
from pyvelo.config.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    RefusalKind,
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
from schedule_helpers import GROUP, HUB, SPOKE, SPOKE_1, SPOKE_2

D, C, A, H = (
    FieldOutcome.DRIFT,
    FieldOutcome.CONFLICT,
    FieldOutcome.APPLY,
    FieldOutcome.HELD,
)
STRANGER: Final = ResourceKey("Edge", "stranger")
HUB_1: Final = ResourceKey("Edge", "ut1-hub 1")
ADDRESS: Final = ("vlans", "corp", "address")
GUEST_DHCP: Final = ("vlans", "guest", "dhcp")
RULES: Final = ("segments", "Global Segment", "firewall")
RULE: Final = (*RULES, "allow-web")


def change(path: FieldPath, outcome: FieldOutcome) -> FieldChange:
    reason = "held: unreadable" if outcome is H else None
    return FieldChange(path, outcome, "p", "d", "o", reason)


def comparison(
    key: ResourceKey, *changes: FieldChange, action: Action = Action.DRIFT
) -> ResourceComparison:
    reason = RefusalKind.NOT_OURS if action is Action.REFUSE else None
    return ResourceComparison(key, action, changes, Life.RECORDED, reason)


PLAN: Final = Plan(
    (
        comparison(
            SPOKE,
            change(ADDRESS, D),
            change(GUEST_DHCP, C),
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
    return chosen(
        selection, verb=verb, plan=plan, guarded=guarded, documents=DOCS, held={}
    )


def refusal(
    selection: Selection,
    verb: Verb = "rollback",
    plan: Plan = PLAN,
    guarded: tuple[Guarded, ...] = (),
) -> str:
    with pytest.raises(SelectionRefused) as refused:
        _ = settle(selection, verb, plan, guarded)
    return str(refused.value)


def parse(*words: str, everything: bool = False) -> Selection:
    return parse_selection(words, DOCS.files, everything=everything)


def test_a_selection_is_parsed_as_the_report_names_resources_and_fields() -> None:
    assert parse("profile", "ut1-spoke", "vlans.corp.address", "edge", "ut1-hub 1") == (
        Named(SPOKE, ADDRESS),
        Named(HUB_1),
    )
    assert parse("Profile", "ut1-spoke", 'segments["Global Segment"]') == (
        Named(SPOKE, ("segments", "Global Segment")),
    )
    assert parse("address-group", "ut1-dc-servers") == (Named(GROUP),)
    assert parse(everything=True) == EVERYTHING


def test_a_selection_may_lead_with_a_report_lines_file() -> None:
    assert parse("profiles/ut1-spoke.yaml", "vlans.corp.address", "edge", "x") == (
        Named(SPOKE, ADDRESS),
        Named(ResourceKey("Edge", "x")),
    )
    assert parse("edges/ut1-spoke-1.yaml", "profile", "profile", "ut1-hub") == (
        Named(SPOKE_1, ("profile",)),
        Named(HUB),
    )
    assert parse("edges/ut1-spoke-1.yaml", "profile") == (Named(SPOKE_1, ("profile",)),)


def test_all_with_a_resource_named_is_refused() -> None:
    with pytest.raises(SelectionRefused) as refused:
        _ = parse("edge", "x", everything=True)
    assert str(refused.value) == "refused: --all names everything; name no more"


@pytest.mark.parametrize(
    ("words", "expected"),
    [
        ((), "refused: name a resource, a field of one, or --all"),
        (
            ("edges", "x"),
            (
                "refused: 'edges' is neither a kind (address-group, service-group,"
                " profile, edge) nor a file of the files"
            ),
        ),
        (("edge",), "refused: edge names no resource"),
        (("edge", "x", "a..b"), "refused: not a field path: 'a..b'"),
    ],
)
def test_a_selection_that_cannot_be_parsed_is_refused(
    words: tuple[str, ...], expected: str
) -> None:
    with pytest.raises(SelectionRefused) as refused:
        _ = parse(*words)
    assert str(refused.value) == expected


def test_a_field_takes_what_drifts_or_conflicts_under_it_a_resource_all() -> None:
    assert settle((Named(SPOKE, ("vlans",)),)).fields == {
        SPOKE: frozenset({ADDRESS, GUEST_DHCP})
    }
    assert settle((Named(SPOKE, GUEST_DHCP),), "adopt").fields == {
        SPOKE: frozenset({GUEST_DHCP})
    }
    assert settle((Named(SPOKE),)).fields == {
        SPOKE: frozenset({ADDRESS, GUEST_DHCP, RULE, RULES})
    }


def test_an_ordered_list_item_is_chosen_with_its_list_order() -> None:
    assert settle((Named(SPOKE, RULE),)).fields == {SPOKE: frozenset({RULE, RULES})}


def test_an_item_is_chosen_when_its_list_order_drifts_too() -> None:
    ordered = Plan((comparison(SPOKE, change(RULES, D), change(RULE, D)),))
    assert settle((Named(SPOKE, RULE),), plan=ordered).fields == {
        SPOKE: frozenset({RULE, RULES})
    }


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
        f"refused: Edge stranger: {RefusalKind.NOT_OURS}; nothing to rollback\n"
        "refused: Edge ut1-spoke-1: no drift or conflict to rollback"
    )


def test_all_takes_every_drift_and_conflict_and_refuses_when_there_is_none() -> None:
    drifted = Plan(PLAN.resources[:1])
    assert settle(EVERYTHING, plan=drifted) == settle((Named(SPOKE),))
    assert refusal(EVERYTHING, "adopt", plan=Plan(())) == (
        "refused: nothing drifted or conflicts; nothing to adopt"
    )


def test_all_leaves_guarded_resources_out_of_adopt_and_in_roll_back() -> None:
    drifted = Plan(PLAN.resources[:1])
    guard = Guarded(SPOKE_1, (ADDRESS,))
    fields = settle((Named(SPOKE),)).fields
    assert settle(EVERYTHING, "adopt", drifted, (guard,)) == Chosen(fields, ())
    assert settle(EVERYTHING, "rollback", drifted, (guard,)) == Chosen(fields, (guard,))
    assert refusal((Named(SPOKE_1),), "adopt", drifted, (guard,)) == (
        "refused: Edge ut1-spoke-1: being built and changed outside the run; roll it"
        " back or undo the edit in the VCO"
    )


async def guarded_spoke(root: Path, *, renamed: bool = False) -> Planned:
    fake, made = await stopped_while_building_spoke(root)
    if renamed:
        ui_rename_profile(fake.store, made, "spoke-elsewhere")
    else:
        first_network(fake, made)["dhcp"]["leaseTimeSeconds"] = 3600
    planned = await plan_unwritten(DOCS, fake.client(), root)
    assert isinstance(planned, Planned)
    return planned


async def test_adopting_a_resource_guarded_while_being_built_is_refused(
    tmp_path: Path,
) -> None:
    planned = await guarded_spoke(tmp_path)
    (guard,) = (g for g in planned.guarded if g.key == SPOKE)
    waiting = [g for g in planned.guarded if g.needs == SPOKE]
    assert waiting
    assert chosen(
        (Named(SPOKE),),
        verb="rollback",
        plan=planned.plan,
        guarded=planned.guarded,
        documents=DOCS,
        held={},
    ) == Chosen({}, (guard,))
    with pytest.raises(SelectionRefused) as refused:
        _ = chosen(
            (Named(SPOKE), Named(waiting[0].key)),
            verb="adopt",
            plan=planned.plan,
            guarded=planned.guarded,
            documents=DOCS,
            held={},
        )
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: being built and changed outside the run; roll"
        " it back or undo the edit in the VCO\n"
        f"refused: {waiting[0].key.label}: waits on Profile ut1-spoke, which changed"
        " outside the run; nothing to adopt"
    )


@pytest.mark.parametrize(
    ("verb", "advice"),
    [
        ("rollback", "rolling that back is not supported yet"),
        ("adopt", "undo the rename in the VCO"),
    ],
)
async def test_a_resource_renamed_while_being_built_is_refused_by_both_verbs(
    tmp_path: Path, verb: Verb, advice: str
) -> None:
    planned = await guarded_spoke(tmp_path, renamed=True)
    with pytest.raises(SelectionRefused) as refused:
        _ = chosen(
            (Named(SPOKE),),
            verb=verb,
            plan=planned.plan,
            guarded=planned.guarded,
            documents=DOCS,
            held={},
        )
    assert str(refused.value) == (
        "refused: Profile ut1-spoke: renamed outside the run to spoke-elsewhere while"
        f" being built; {advice}"
    )


async def test_adopting_a_retired_resource_changed_in_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = FolderStore(state, "lab").load().ids[SPOKE_2]
    edit_corp_address(fake, fake.store.stacks[made].edge, "10.2.10.5")
    docs = retiring(DOCS, SPOKE_2)
    report = await plan_unwritten(docs, fake.client(), state)
    assert not isinstance(report, Planned)
    assert report.plan is not None
    selection = (Named(SPOKE_2),)
    with pytest.raises(SelectionRefused) as refused:
        _ = chosen(
            selection,
            verb="adopt",
            plan=report.plan,
            guarded=(),
            documents=docs,
            held={},
        )
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2: retired; to keep it, restore its file"
    )
    rolled = chosen(
        selection,
        verb="rollback",
        plan=report.plan,
        guarded=(),
        documents=docs,
        held={},
    )
    assert rolled == Chosen({SPOKE_2: frozenset({ADDRESS})}, ())
