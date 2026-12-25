"""An Edge's high availability: a pair of Edges, one active and one standby, or none."""

from typing import Annotated, Final, Literal

from pydantic import Field

from pyvelo.manage.model.common import UserModel
from pyvelo.manage.ownership import Tagged

HIGH_AVAILABILITY_FIELD: Final = "high_availability"
_MODE: Final = "mode"
NO_PAIR: Final = (_MODE, "none")
"""The leaf an Edge reads as when nobody set up a pair."""


class ActiveStandby(UserModel):
    """A pair of Edges at the site, one active and one standby."""

    mode: Literal["active_standby"]
    """active_standby for a pair of Edges."""
    interface: str = "GE1"
    """The port that joins the two Edges, an enabled access port, such as GE1."""
    unique_lan_mac: bool = False
    """true for each Edge's own MAC address on LAN ports, false for one they share."""


class NoHighAvailability(UserModel):
    """One Edge at the site, with no pair."""

    mode: Literal["none"]
    """none for a single Edge."""


type HighAvailability = Annotated[
    ActiveStandby | NoHighAvailability,
    Field(discriminator=_MODE),
    Tagged(_MODE),
]
