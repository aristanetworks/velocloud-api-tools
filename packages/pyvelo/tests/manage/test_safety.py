from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Interface

from pyvelo.core.json import ABSENT
from pyvelo.manage.bindings.base import Source
from pyvelo.manage.compare import Action, FieldChange, FieldOutcome, ResourceComparison
from pyvelo.manage.life import Life
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge_vlans import EdgeVlan
from pyvelo.manage.operations.change import AssignProfile, SetDeviceSecretsOff
from pyvelo.manage.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    ProvisionEdge,
)
from pyvelo.manage.operations.delete import DeleteEdge, DeleteProfile
from pyvelo.manage.operations.roles import EnableBackhaul, EnableHub
from pyvelo.manage.plan import Plan, plan_offline
from pyvelo.manage.read import Observation
from pyvelo.manage.safety import removed_keys
from pyvelo.manage.safety_state import State
from pyvelo.manage.steps import (
    Call,
    Step,
    Write,
    steps_for,
)
from schedule_documents import (
    DEFAULTED,
    DOCS,
    SEEN,
    unlisted,
    with_profile,
    without_guest,
    without_guest_edge,
    without_guest_profile,
)
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    checked_steps,
    planned,
    refused_steps,
)

SPOKE_B = ResourceKey("Profile", "ut1-spoke-b")
HUB_1_USED = tuple(
    f'Profile ut1-spoke segments["Global Segment"].vpn.{field} refers to'
    " Edge ut1-hub-1, which does not exist after this step"
    for field in ("hubs", "backhaul")
)


def comparison(p: Plan, key: ResourceKey) -> ResourceComparison:
    return next(c for c in p.resources if c.key == key)


def write(p: Plan, key: ResourceKey, source: Source) -> Write:
    found = steps_for(comparison(p, key), None, None)
    return next(
        s
        for s in (*found.build, *found.remove)
        if isinstance(s, Write) and s.source == source and not s.creation
    )


def creation(key: ResourceKey) -> Write:
    return Write(key, "firewall", (), "build", creation=True)


def provision(edge: ResourceKey, profile: ResourceKey) -> Call:
    return Call(ProvisionEdge(edge, profile, "edge6X0", "lab-licence"))


def hub_and_spoke_steps(p: Plan) -> list[Step]:
    prefixes = DEFAULTED.address_groups[GROUP.name].prefixes
    edges = [
        step
        for edge in (SPOKE_1, SPOKE_2)
        for step in (
            provision(edge, SPOKE),
            Call(SetDeviceSecretsOff(edge)),
            write(p, edge, "deviceSettings"),
        )
    ]
    return [
        Call(CreateAddressGroup(GROUP, prefixes, ())),
        Call(CreateProfile(HUB)),
        creation(HUB),
        write(p, HUB, "deviceSettings"),
        write(p, HUB, "QOS"),
        write(p, HUB, "firewall"),
        provision(HUB_1, HUB),
        Call(SetDeviceSecretsOff(HUB_1)),
        write(p, HUB_1, "deviceSettings"),
        Call(CreateProfile(SPOKE)),
        creation(SPOKE),
        Call(EnableHub(SPOKE, HUB_1, GLOBAL_SEGMENT)),
        Call(EnableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT)),
        write(p, SPOKE, "deviceSettings"),
        write(p, SPOKE, "QOS"),
        write(p, SPOKE, "firewall"),
        *edges,
    ]


def test_hub_and_spoke_creation_order_is_safe() -> None:
    p = plan_offline(DOCS)
    assert checked_steps(hub_and_spoke_steps(p), p, DEFAULTED, {}) == ()


def test_editing_an_edge_before_its_profile_exists_is_refused() -> None:
    p = plan_offline(DOCS)
    error = refused_steps(
        [provision(SPOKE_1, SPOKE), Call(CreateProfile(SPOKE))], p, DEFAULTED, {}
    )
    assert error.step == 1
    assert error.problems == (
        (
            "provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence lab-licence)"
            " needs Profile ut1-spoke, which does not exist before this step"
        ),
    )
    assert str(error) == (
        "step 1 (provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence"
        " lab-licence)): provision Edge ut1-spoke-1 on ut1-spoke (edge6X0, licence"
        " lab-licence) needs Profile ut1-spoke, which does not exist before this step"
    )


def test_deleting_a_listed_hub_first_is_refused() -> None:
    docs = with_profile(
        DEFAULTED.without((HUB_1,)), unlisted(DEFAULTED.profiles[SPOKE.name])
    )
    p = planned(docs, SEEN)
    steps = [Call(DeleteEdge(HUB_1)), write(p, SPOKE, "deviceSettings")]
    error = refused_steps(steps, p, docs, SEEN)
    assert (error.step, error.problems) == (1, HUB_1_USED)


def test_removing_a_vlan_drops_the_edges_entries() -> None:
    docs = without_guest(DEFAULTED)
    p = planned(docs, SEEN)
    assert checked_steps([write(p, SPOKE, "deviceSettings")], p, docs, SEEN) == ()


def test_removing_a_vlan_beside_a_drifted_vlan_drops_the_edges_entries() -> None:
    docs = without_guest(DEFAULTED)
    spoke = SEEN[SPOKE].value
    assert isinstance(spoke, Profile)
    corp = spoke.vlans["corp"]
    lease = corp.dhcp.model_copy(update={"lease": timedelta(hours=12)})
    vlans = {**spoke.vlans, "corp": corp.model_copy(update={"dhcp": lease})}
    seen = {**SEEN, SPOKE: Observation(spoke.model_copy(update={"vlans": vlans}), {})}
    p = planned(docs, seen, SEEN)
    outcomes = {c.path[:2]: c.outcome for c in comparison(p, SPOKE).changes}
    assert outcomes[("vlans", "corp")] is FieldOutcome.DRIFT
    assert checked_steps([write(p, SPOKE, "deviceSettings")], p, docs, seen) == ()


def test_a_partly_written_map_has_the_written_entries_and_the_vcos_others() -> None:
    spoke = SEEN[SPOKE].value
    assert isinstance(spoke, Profile)
    corp = spoke.vlans["corp"]
    wanted, stored = (
        spoke.model_copy(update={"vlans": dict.fromkeys(names, corp)})
        for names in (
            ("corp", "added", "partial", "gone"),
            ("corp", "removed", "extra"),
        )
    )
    state = State({SPOKE: wanted}, {SPOKE: stored}, {}, {SPOKE}, {SPOKE: "observed"})
    state.set(SPOKE, ("vlans",), "both")
    state.written[SPOKE] = [
        FieldChange(("vlans", name, "vlan_id"), FieldOutcome.APPLY, old, new, old)
        for name, old, new in (
            ("added", ABSENT, 40),
            ("partial", ABSENT, 50),
            ("removed", 20, ABSENT),
        )
    ]
    state.waiting[SPOKE, ("vlans",)] = [("vlans", "partial", "segment")]
    assert state.map_keys(SPOKE, ("vlans",)) == {"corp", "added", "extra"}


def test_moving_an_edge_to_a_profile_without_its_vlans_is_refused() -> None:
    spoke_b = without_guest_profile(DEFAULTED.profiles[SPOKE.name], SPOKE_B.name)
    seen = {**SEEN, SPOKE_B: Observation(spoke_b, {})}
    moved = without_guest_edge(DEFAULTED.edges[SPOKE_1.name], SPOKE_B.name)
    docs = replace(
        DEFAULTED,
        profiles={**DEFAULTED.profiles, SPOKE_B.name: spoke_b},
        edges={**DEFAULTED.edges, SPOKE_1.name: moved},
    )
    p = planned(docs, seen)
    steps = [
        Call(AssignProfile(SPOKE_1, SPOKE_B)),
        write(p, SPOKE_1, "deviceSettings"),
    ]
    error = refused_steps(steps, p, docs, seen)
    assert (error.step, error.problems) == (
        1,
        (
            (
                "Edge ut1-spoke-1 vlans names guest,"
                " which Profile ut1-spoke-b vlans lacks after this step"
            ),
        ),
    )


def test_delete_used_by_an_unmanaged_object_is_refused() -> None:
    docs = DEFAULTED.without((SPOKE, SPOKE_1, SPOKE_2))
    p = planned(docs, SEEN)
    steps = [
        Call(DeleteEdge(SPOKE_1)),
        Call(DeleteEdge(SPOKE_2)),
        Call(DeleteProfile(SPOKE)),
    ]
    other = ResourceKey("Edge", "other")
    error = refused_steps(steps, p, docs, SEEN, {other: frozenset({SPOKE})})
    assert (error.step, error.problems) == (
        3,
        (
            (
                "Profile ut1-spoke is still used in the VCO by Edge other,"
                " which these files do not manage"
            ),
        ),
    )


def test_held_field_that_may_use_the_target_blocks_its_delete() -> None:
    held = {("segments", GLOBAL_SEGMENT, "vpn"): "r"}
    seen = {**SEEN, SPOKE: Observation(SEEN[SPOKE].value, held)}
    docs = DEFAULTED.without((HUB_1,))
    p = planned(docs, seen)
    error = refused_steps([Call(DeleteEdge(HUB_1))], p, docs, seen)
    assert (error.step, error.problems) == (
        1,
        (
            (
                "cannot tell whether Profile ut1-spoke uses Edge ut1-hub-1:"
                ' segments["Global Segment"].vpn is held'
            ),
        ),
    )


def test_a_dangling_reference_already_in_the_vco_is_reported_not_refused() -> None:
    seen = {k: o for k, o in SEEN.items() if k != HUB_1}
    edge = DEFAULTED.edges[SPOKE_1.name]
    readdressed = edge.model_copy(
        update={
            "vlans": {
                **edge.vlans,
                "corp": EdgeVlan(address=IPv4Interface("10.1.10.2/24")),
            }
        }
    )
    docs = DEFAULTED.without((HUB_1,))
    docs = replace(docs, edges={**docs.edges, SPOKE_1.name: readdressed})
    p = planned(docs, seen)
    steps = [write(p, SPOKE_1, "deviceSettings")]
    assert checked_steps(steps, p, docs, seen) == HUB_1_USED


def test_a_step_left_out_fails_the_final_check() -> None:
    p = plan_offline(DOCS)
    error = refused_steps(hub_and_spoke_steps(p)[:-1], p, DEFAULTED, {})
    assert error.step == "end"
    assert error.problems == (
        "Edge ut1-spoke-2 interfaces is not as the files state it",
        "Edge ut1-spoke-2 vlans is not as the files state it",
    )
    assert str(error).startswith("after the last step: ")


def test_a_held_referrer_is_not_checked() -> None:
    seen = {**SEEN, SPOKE_2: Observation(SEEN[SPOKE_2].value, {("vlans",): "r"})}
    docs = replace(
        DEFAULTED,
        profiles={
            **DEFAULTED.profiles,
            SPOKE.name: without_guest_profile(DEFAULTED.profiles[SPOKE.name]),
        },
        edges={
            **DEFAULTED.edges,
            SPOKE_1.name: without_guest_edge(DEFAULTED.edges[SPOKE_1.name]),
        },
    )
    p = planned(docs, seen)
    assert checked_steps([write(p, SPOKE, "deviceSettings")], p, docs, seen) == ()


def test_a_held_referrer_is_not_checked_against_a_profile_it_moves_to() -> None:
    spoke_b = without_guest_profile(DEFAULTED.profiles[SPOKE.name], SPOKE_B.name)
    held = Observation(SEEN[SPOKE_1].value, {("vlans",): "r"})
    seen = {**SEEN, SPOKE_B: Observation(spoke_b, {}), SPOKE_1: held}
    moved = DEFAULTED.edges[SPOKE_1.name].model_copy(update={"profile": SPOKE_B.name})
    docs = replace(
        DEFAULTED,
        profiles={**DEFAULTED.profiles, SPOKE_B.name: spoke_b},
        edges={**DEFAULTED.edges, SPOKE_1.name: moved},
    )
    p = planned(docs, seen)
    steps = [Call(AssignProfile(SPOKE_1, SPOKE_B))]
    assert checked_steps(steps, p, docs, seen) == ()


def test_a_write_removes_an_entry_only_with_every_leaf_planned_under_it() -> None:
    gone = FieldChange(
        ("vlans", "guest", "vlan_id"), FieldOutcome.APPLY, 30, ABSENT, 30
    )
    lease = ("vlans", "guest", "dhcp", "lease")
    kept = FieldChange(lease, FieldOutcome.HELD, "24h", ABSENT, "5h", "r")
    step = Write(SPOKE, "deviceSettings", (gone,), "build")
    whole = ResourceComparison(SPOKE, Action.UPDATE, (gone,), Life.RECORDED)
    assert removed_keys(step, ("vlans",), whole) == {"guest"}
    partial = replace(whole, changes=(gone, kept))
    assert removed_keys(step, ("vlans",), partial) == frozenset()
    lost = FieldChange(lease, FieldOutcome.CONVERGED, "24h", ABSENT, ABSENT)
    converged = replace(whole, changes=(gone, lost))
    assert removed_keys(step, ("vlans",), converged) == {"guest"}
    only_lost = replace(whole, changes=(lost,))
    firewall = Write(SPOKE, "firewall", (), "build")
    for written in (firewall, replace(firewall, creation=True)):
        assert removed_keys(written, ("vlans",), only_lost) == frozenset()
    assert removed_keys(step, ("vlans",), None) == frozenset()
