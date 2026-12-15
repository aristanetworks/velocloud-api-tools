from typing import Final

from pyvelo.config.flatten import FieldPath, Flat, flatten
from pyvelo.config.guard import Guarded, blocked, guarded
from pyvelo.config.model import ResourceKey
from pyvelo.config.state import EMPTY, Building, Sending, State
from pyvelo.core.json import Json
from schedule_documents import DOCS, GROUP, HUB, HUB_1, SPOKE, SPOKE_1, SPOKE_2

GE1: Final[FieldPath] = ("models", "edge6X0", "interfaces", "GE1")
MODELS: Final[FieldPath] = ("models",)
LAN: Final[Json] = {"mode": "routed", "role": "lan", "addressing": "dhcp"}
SWITCHED: Final[Json] = {"mode": "switched", "role": "lan", "addressing": "dhcp"}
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
