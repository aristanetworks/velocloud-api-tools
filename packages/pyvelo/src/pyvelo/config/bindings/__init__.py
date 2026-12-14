"""The registered bindings, by what they read into."""

from typing import Final

from pyvelo.config.bindings.base import (
    EdgeBinding,
    EdgeSegmentBinding,
    ProfileBinding,
    ProfileSegmentBinding,
)
from pyvelo.config.bindings.resources import EdgeIdentity

PROFILE: Final[list[ProfileBinding[object]]] = []
PROFILE_SEGMENT: Final[list[ProfileSegmentBinding[object]]] = []
EDGE: Final[list[EdgeBinding[object]]] = [
    EdgeIdentity("profile"),
    EdgeIdentity("model"),
    EdgeIdentity("licence"),
]
EDGE_SEGMENT: Final[list[EdgeSegmentBinding[object]]] = []
