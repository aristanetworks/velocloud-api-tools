from typing import Final

from pyvelo.config.model import ResourceKey
from pyvelo.config.pending import Claims, claims

SPOKE: Final = ResourceKey("Profile", "ut1-spoke")
GROUP: Final = ResourceKey("AddressGroup", "ut1-dc-servers")
HUB: Final = ResourceKey("Profile", "ut1-hub")
EDGE: Final = ResourceKey("Edge", "ut1-spoke-1")


def test_a_pending_create_with_its_object_is_claimed() -> None:
    assert claims({SPOKE}, {SPOKE: 12, GROUP: 3}, {}) == Claims(
        {SPOKE: 12}, frozenset()
    )


def test_a_pending_create_with_no_object_is_dropped() -> None:
    assert claims({SPOKE, GROUP}, {GROUP: 3}, {}) == Claims(
        {GROUP: 3}, frozenset({SPOKE})
    )


def test_a_pending_create_is_claimed_with_an_id_another_kind_holds() -> None:
    assert claims({SPOKE}, {SPOKE: 5}, {EDGE: 5}) == Claims({SPOKE: 5}, frozenset())


def test_a_pending_create_is_dropped_on_an_id_its_own_kind_holds() -> None:
    assert claims({SPOKE}, {SPOKE: 5}, {HUB: 5}) == Claims({}, frozenset({SPOKE}))
