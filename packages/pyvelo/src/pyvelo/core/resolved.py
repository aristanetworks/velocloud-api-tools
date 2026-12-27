"""Where a value in effect comes from: the edge, its profile or a default."""

from enum import StrEnum

__all__ = ["Origin"]


class Origin(StrEnum):
    """Where a value in effect comes from."""

    EDGE = "edge"
    PROFILE = "profile"
    FACTORY = "factory"
