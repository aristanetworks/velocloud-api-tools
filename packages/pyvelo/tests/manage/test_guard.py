from dataclasses import replace
from typing import Final

from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath, Flat, flatten, starts_with
from pyvelo.manage.guard import Guarded, blocked, guarded, refreshed
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import EMPTY, Building, Sending, State
from schedule_documents import DOCS
from schedule_helpers import GROUP, HUB, HUB_1, SPOKE, SPOKE_1, SPOKE_2

GE1: Final[FieldPath] = ("models", "edge6X0", "interfaces", "GE1")
MODELS: Final[FieldPath] = ("models",)
LAN: Final[Json] = {
    "mode": "lan",
    "addressing": "dhcp",
    "advertise": True,
}
SWITCHED: Final[Json] = {
    "mode": "switched",
    "segment": "Global Segment",
    "addressing": "dhcp",
}
HUB_LEAVES: Final = dict(flatten(DOCS.profiles["ut1-hub"]).leaves)


def building(key: ResourceKey, sending: Sending | None = None) -> State:
    return State(None, {key: 1}, frozenset(), {}, {key: Building(HUB_LEAVES, sending)})


def observed(ge1: Json | None = None) -> dict[ResourceKey, Flat]:
    leaves = HUB_LEAVES if ge1 is None else HUB_LEAVES | {GE1: ge1}
    return {HUB: Flat(leaves, frozenset())}


def test_an_unchanged_new_resource_is_not_guarded() -> None:
    assert guarded(building(HUB), observed(), {HUB}) == ()


def test_a_difference_is_guarded_with_its_paths() -> None:
    assert guarded(building(HUB), observed(LAN), {HUB}) == (Guarded(HUB, (GE1,)),)


def test_a_difference_under_sending_with_the_intended_value_is_accepted() -> None:
    sending = Sending(frozenset({MODELS}), {**HUB_LEAVES, GE1: LAN})
    assert guarded(building(HUB, sending), observed(LAN), {HUB}) == ()


def test_a_difference_under_sending_unlike_its_intended_value_is_guarded() -> None:
    sending = Sending(frozenset({MODELS}), {**HUB_LEAVES, GE1: LAN})
    assert guarded(building(HUB, sending), observed(SWITCHED), {HUB}) == (
        Guarded(HUB, (GE1,)),
    )


def test_a_claimed_create_is_not_guarded() -> None:
    state = State(None, {HUB: 1}, frozenset(), {}, {})
    assert guarded(state, observed(LAN), {HUB}) == ()
    assert guarded(EMPTY, observed(LAN), {HUB}) == ()


def test_referrers_are_blocked_transitively() -> None:
    assert blocked((Guarded(HUB, (GE1,)),), DOCS) == (
        Guarded(HUB, (GE1,)),
        Guarded(SPOKE, (), HUB),
        Guarded(HUB_1, (), HUB),
        Guarded(SPOKE_1, (), HUB),
        Guarded(SPOKE_2, (), HUB),
    )
    assert GROUP not in {g.key for g in blocked((Guarded(HUB, ()),), DOCS)}


SPOKE_LEAVES: Final = dict(flatten(DOCS.profiles["ut1-spoke"]).leaves)
EDGE_LEAVES: Final = dict(flatten(DOCS.edges["ut1-spoke-1"]).leaves)
VLANS: Final[FieldPath] = ("vlans",)
GUEST: Final[FieldPath] = ("vlans", "guest")
LICENCE: Final[FieldPath] = ("licence",)


def without_guest(leaves: dict[FieldPath, Json]) -> dict[FieldPath, Json]:
    return {p: v for p, v in leaves.items() if not starts_with(p, GUEST)}


def in_flight() -> State:
    sent = {p: v for p, v in without_guest(SPOKE_LEAVES).items() if p[:1] == VLANS}
    return State(
        None,
        {SPOKE: 1, SPOKE_1: 2},
        frozenset(),
        {},
        {
            SPOKE: Building(SPOKE_LEAVES, Sending(frozenset({VLANS}), sent)),
            SPOKE_1: Building(EDGE_LEAVES),
        },
    )


def resumed(
    profile: dict[FieldPath, Json], edge: dict[FieldPath, Json]
) -> dict[ResourceKey, Flat]:
    return {SPOKE: Flat(profile, frozenset()), SPOKE_1: Flat(edge, frozenset())}


def guarded_after_refresh(seen: dict[ResourceKey, Flat]) -> set[str]:
    state = in_flight()
    found = refreshed(state, seen, DOCS, {SPOKE, SPOKE_1})
    state = replace(state, building={**state.building, **found})
    return {g.key.name for g in guarded(state, seen, {SPOKE, SPOKE_1})}


def test_a_confirmed_write_refreshes_a_referrers_cascaded_vlan_rows() -> None:
    seen = resumed(without_guest(SPOKE_LEAVES), without_guest(EDGE_LEAVES))
    assert guarded_after_refresh(seen) == set()


def test_a_confirmed_write_leaves_a_referrers_other_differences_guarded() -> None:
    edge = without_guest(EDGE_LEAVES) | {LICENCE: "other-licence"}
    seen = resumed(without_guest(SPOKE_LEAVES), edge)
    assert guarded_after_refresh(seen) == {"ut1-spoke-1"}


def test_an_unconfirmed_write_refreshes_nothing() -> None:
    seen = resumed(SPOKE_LEAVES, without_guest(EDGE_LEAVES))
    assert refreshed(in_flight(), seen, DOCS, {SPOKE, SPOKE_1}) == {}
    assert guarded_after_refresh(seen) == {"ut1-spoke-1"}


def test_the_paths_of_a_guarded_resource_sort_digits_as_numbers() -> None:
    vlans: dict[FieldPath, Json] = {("vlans", name): True for name in ("10", "2")}
    changed = {HUB: Flat(HUB_LEAVES | vlans, frozenset())}
    assert guarded(building(HUB), changed, {HUB}) == (
        Guarded(HUB, (("vlans", "2"), ("vlans", "10"))),
    )
