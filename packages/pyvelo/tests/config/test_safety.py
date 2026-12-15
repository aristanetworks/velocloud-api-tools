from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import timedelta
from ipaddress import IPv4Interface
from pathlib import Path

import pytest
from lab_stages import snapshot
from pyvelo.config.bindings.base import Source
from pyvelo.config.compare import FieldOutcome, ResourceComparison
from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import Edge, Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.edge import EdgeVlan
from pyvelo.config.operations import (
    AssignProfile,
    CreateAddressGroup,
    CreateProfile,
    DeleteEdge,
    DeleteProfile,
    EnableBackhaul,
    EnableHub,
    ProvisionEdge,
    SetDeviceSecretsOff,
)
from pyvelo.config.plan import Plan, plan, plan_offline
from pyvelo.config.read import Observation, observed_flat, read_snapshot
from pyvelo.config.referrers import foreign_references
from pyvelo.config.safety import ScheduleRefused, check_steps
from pyvelo.config.steps import (
    Call,
    Step,
    Write,
    steps_for,
)
from pyvelo.config.validate import check
from schedule_helpers import observed

DATA = Path(__file__).parent / "hub_and_spokes"
DOCS = check(load_documents(DATA))
D = with_defaults(DOCS, {})
SEEN = observed(DOCS)
GROUP = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB = ResourceKey("Profile", "ut1-hub")
SPOKE = ResourceKey("Profile", "ut1-spoke")
SPOKE_B = ResourceKey("Profile", "ut1-spoke-b")
HUB_1 = ResourceKey("Edge", "ut1-hub-1")
SPOKE_1 = ResourceKey("Edge", "ut1-spoke-1")
SPOKE_2 = ResourceKey("Edge", "ut1-spoke-2")
HUB_AND_SPOKE_KEYS = (GROUP, HUB, SPOKE, HUB_1, SPOKE_1, SPOKE_2)
HUB_1_USED = (
    "Profile ut1-spoke refers to Edge ut1-hub-1, which does not exist after this step"
)


def planned(docs: Documents, seen: Mapping[ResourceKey, Observation]) -> Plan:
    flats = {key: observed_flat(o) for key, o in seen.items()}
    held = {key: o.held for key, o in seen.items() if o.held}
    return plan(docs, flats, flats, tuple(seen), held)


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
    prefixes = D.address_groups[GROUP.name].prefixes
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
        Call(CreateAddressGroup(GROUP, prefixes)),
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


def refused(
    steps: Sequence[Step],
    p: Plan,
    docs: Documents,
    seen: Mapping[ResourceKey, Observation],
    foreign: Mapping[ResourceKey, frozenset[ResourceKey]] | None = None,
) -> ScheduleRefused:
    with pytest.raises(ScheduleRefused) as caught:
        _ = check_steps(steps, p, docs, seen, foreign or {})
    return caught.value


def without_guest_profile(profile: Profile, name: str | None = None) -> Profile:
    settings = profile.models["edge6X0"]
    trunk = settings.interfaces["GE2"].model_copy(update={"vlans": ("corp", "voice")})
    interfaces = {**settings.interfaces, "GE2": trunk}
    return profile.model_copy(
        update={
            "name": name or profile.name,
            "vlans": {k: v for k, v in profile.vlans.items() if k != "guest"},
            "models": {
                "edge6X0": settings.model_copy(update={"interfaces": interfaces})
            },
        }
    )


def without_guest_edge(edge: Edge, profile: str | None = None) -> Edge:
    return edge.model_copy(
        update={
            "profile": profile or edge.profile,
            "vlans": {k: v for k, v in edge.vlans.items() if k != "guest"},
        }
    )


def without(docs: Documents, *keys: ResourceKey) -> Documents:
    return replace(
        docs,
        profiles={
            n: p
            for n, p in docs.profiles.items()
            if ResourceKey("Profile", n) not in keys
        },
        edges={
            n: e for n, e in docs.edges.items() if ResourceKey("Edge", n) not in keys
        },
    )


def test_hub_and_spoke_creation_order_is_safe() -> None:
    p = plan_offline(DOCS)
    assert check_steps(hub_and_spoke_steps(p), p, D, {}, {}) == ()


def test_editing_an_edge_before_its_profile_exists_is_refused() -> None:
    p = plan_offline(DOCS)
    error = refused([provision(SPOKE_1, SPOKE), Call(CreateProfile(SPOKE))], p, D, {})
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
    spoke = D.profiles[SPOKE.name]
    vpn = spoke.segments[GLOBAL_SEGMENT].vpn
    assert vpn is not None
    unlisted = vpn.model_copy(update={"hubs": (), "backhaul": ()})
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"vpn": unlisted})
    docs = without(D, HUB_1)
    docs = replace(
        docs,
        profiles={
            **docs.profiles,
            SPOKE.name: spoke.model_copy(
                update={"segments": {GLOBAL_SEGMENT: segment}}
            ),
        },
    )
    p = planned(docs, SEEN)
    steps = [Call(DeleteEdge(HUB_1)), write(p, SPOKE, "deviceSettings")]
    error = refused(steps, p, docs, SEEN)
    assert (error.step, error.problems) == (1, (HUB_1_USED,))


def test_removing_a_vlan_drops_the_edges_entries() -> None:
    docs = replace(
        D,
        profiles={
            **D.profiles,
            SPOKE.name: without_guest_profile(D.profiles[SPOKE.name]),
        },
        edges={
            name: without_guest_edge(e) if e.profile == SPOKE.name else e
            for name, e in D.edges.items()
        },
    )
    p = planned(docs, SEEN)
    assert check_steps([write(p, SPOKE, "deviceSettings")], p, docs, SEEN, {}) == ()


def test_removing_a_vlan_beside_a_drifted_vlan_drops_the_edges_entries() -> None:
    docs = replace(
        D,
        profiles={
            **D.profiles,
            SPOKE.name: without_guest_profile(D.profiles[SPOKE.name]),
        },
        edges={
            name: without_guest_edge(e) if e.profile == SPOKE.name else e
            for name, e in D.edges.items()
        },
    )
    spoke = SEEN[SPOKE].value
    assert isinstance(spoke, Profile)
    corp = spoke.vlans["corp"]
    lease = corp.dhcp.model_copy(update={"lease": timedelta(hours=8)})
    vlans = {**spoke.vlans, "corp": corp.model_copy(update={"dhcp": lease})}
    seen = {**SEEN, SPOKE: Observation(spoke.model_copy(update={"vlans": vlans}), {})}
    previous = {key: observed_flat(o) for key, o in SEEN.items()}
    now = {key: observed_flat(o) for key, o in seen.items()}
    p = plan(docs, previous, now, tuple(seen), {})
    outcomes = {c.path[:2]: c.outcome for c in comparison(p, SPOKE).changes}
    assert outcomes[("vlans", "corp")] is FieldOutcome.DRIFT
    assert check_steps([write(p, SPOKE, "deviceSettings")], p, docs, seen, {}) == ()


def test_moving_an_edge_to_a_profile_without_its_vlans_is_refused() -> None:
    spoke_b = without_guest_profile(D.profiles[SPOKE.name], SPOKE_B.name)
    seen = {**SEEN, SPOKE_B: Observation(spoke_b, {})}
    moved = without_guest_edge(D.edges[SPOKE_1.name], SPOKE_B.name)
    docs = replace(
        D,
        profiles={**D.profiles, SPOKE_B.name: spoke_b},
        edges={**D.edges, SPOKE_1.name: moved},
    )
    p = planned(docs, seen)
    steps = [
        Call(AssignProfile(SPOKE_1, SPOKE_B)),
        write(p, SPOKE_1, "deviceSettings"),
    ]
    error = refused(steps, p, docs, seen)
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
    docs = without(D, SPOKE, SPOKE_1, SPOKE_2)
    p = planned(docs, SEEN)
    steps = [
        Call(DeleteEdge(SPOKE_1)),
        Call(DeleteEdge(SPOKE_2)),
        Call(DeleteProfile(SPOKE)),
    ]
    foreign = {ResourceKey("Edge", "other"): frozenset({SPOKE})}
    error = refused(steps, p, docs, SEEN, foreign)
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
    docs = without(D, HUB_1)
    p = planned(docs, seen)
    error = refused([Call(DeleteEdge(HUB_1))], p, docs, seen)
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
    edge = D.edges[SPOKE_1.name]
    readdressed = edge.model_copy(
        update={
            "vlans": {
                **edge.vlans,
                "corp": EdgeVlan(address=IPv4Interface("10.1.10.2/24")),
            }
        }
    )
    docs = without(D, HUB_1)
    docs = replace(docs, edges={**docs.edges, SPOKE_1.name: readdressed})
    p = planned(docs, seen)
    steps = [write(p, SPOKE_1, "deviceSettings")]
    assert check_steps(steps, p, docs, seen, {}) == (HUB_1_USED,)


def test_a_step_left_out_fails_the_final_check() -> None:
    p = plan_offline(DOCS)
    error = refused(hub_and_spoke_steps(p)[:-1], p, D, {})
    assert error.step == "end"
    assert error.problems == (
        "Edge ut1-spoke-2 interfaces is not as the files state it",
        "Edge ut1-spoke-2 vlans is not as the files state it",
    )
    assert str(error).startswith("after the last step: ")


def test_a_held_referrer_is_not_checked() -> None:
    seen = {**SEEN, SPOKE_2: Observation(SEEN[SPOKE_2].value, {("vlans",): "r"})}
    docs = replace(
        D,
        profiles={
            **D.profiles,
            SPOKE.name: without_guest_profile(D.profiles[SPOKE.name]),
        },
        edges={**D.edges, SPOKE_1.name: without_guest_edge(D.edges[SPOKE_1.name])},
    )
    p = planned(docs, seen)
    assert check_steps([write(p, SPOKE, "deviceSettings")], p, docs, seen, {}) == ()


def test_a_held_referrer_is_not_checked_against_a_profile_it_moves_to() -> None:
    spoke_b = without_guest_profile(D.profiles[SPOKE.name], SPOKE_B.name)
    held = Observation(SEEN[SPOKE_1].value, {("vlans",): "r"})
    seen = {**SEEN, SPOKE_B: Observation(spoke_b, {}), SPOKE_1: held}
    moved = D.edges[SPOKE_1.name].model_copy(update={"profile": SPOKE_B.name})
    docs = replace(
        D,
        profiles={**D.profiles, SPOKE_B.name: spoke_b},
        edges={**D.edges, SPOKE_1.name: moved},
    )
    p = planned(docs, seen)
    steps = [Call(AssignProfile(SPOKE_1, SPOKE_B))]
    assert check_steps(steps, p, docs, seen, {}) == ()


def test_foreign_references_of_a_stage() -> None:
    managed = [k for k in HUB_AND_SPOKE_KEYS if k != SPOKE_2]
    assert foreign_references(snapshot("17-spoke-edges"), managed) == {
        SPOKE_2: frozenset({SPOKE})
    }


def test_foreign_references_of_a_hub_listing() -> None:
    found = foreign_references(snapshot("08-hub-designated"), {HUB, HUB_1})
    assert HUB_1 in found[SPOKE]
    stage = snapshot("26-delete-address-group")
    foreign = foreign_references(stage, HUB_AND_SPOKE_KEYS)
    listing = ResourceKey("Profile", "configuration 11817")
    assert foreign == {listing: frozenset({HUB_1})}
    seen = read_snapshot(stage)
    docs = without(D, HUB_1)
    error = refused([Call(DeleteEdge(HUB_1))], planned(docs, seen), docs, seen, foreign)
    assert (error.step, error.problems) == (
        1,
        (
            (
                "Edge ut1-hub-1 is still used in the VCO by Profile configuration"
                " 11817, which these files do not manage"
            ),
        ),
    )
