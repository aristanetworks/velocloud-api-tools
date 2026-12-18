"""VCO versions, feature releases, and the versions an API method is available in.

Legend:
- old format: versions before 7.0, ``a.b.c.d``. ``a.b.0.0`` is a feature release;
  bug fixes raise the last two numbers, so every ``a.b.*`` has the features of ``a.b``.
- new format: versions from 7.0 on, ``a.b.c.d`` with an optional ``F`` or ``M``
  suffix. ``a.b.c.0F`` is a feature release and its bug fixes raise the last number;
  a version without a suffix is read as one of these, though it compares unequal to
  the same version written with ``F``. A version ending in ``M`` is not a feature
  release: it has the features of the feature release before it, so ``7.0.3.xM``
  has those of ``7.0.2`` and an M line's ``a.b.c`` has no feature release of its own.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, Literal, Self, override

type Suffix = Literal["", "F", "M"]

_NEW_FORMAT_FROM: Final = 7
_VERSION: Final = re.compile(r"(\d+)\.(\d+)\.(\d+)\.(\d+)([FM]?)")
_SUFFIXES: Final[Mapping[str, Suffix]] = {"": "", "F": "F", "M": "M"}


class VcoVersionError(ValueError):
    """A malformed or contradictory VCO version, feature release or availability."""


@dataclass(frozen=True, order=True)
class FeatureRelease:
    """A VCO feature release, the version a set of API methods is first in."""

    major: int
    minor: int
    feature: int = 0
    """The third number; always 0 before 7.0, where features change only with a.b."""

    def __post_init__(self) -> None:
        """Refuse negative numbers, and a third number before 7.0."""
        if min(self.major, self.minor, self.feature) < 0:
            raise VcoVersionError(f"feature release {self} has a negative number")
        if self.major < _NEW_FORMAT_FROM and self.feature != 0:
            raise VcoVersionError(
                f"feature release {self}: before 7.0 a feature release is a.b.0"
            )

    @override
    def __str__(self) -> str:
        """The release as ``a.b.c``."""
        return f"{self.major}.{self.minor}.{self.feature}"


OLDEST_SUPPORTED: Final = FeatureRelease(5, 2)
"""The oldest VCO feature release pyvelo supports."""


@dataclass(frozen=True)
class VcoVersion:
    """The version a VCO reports, such as ``7.0.1.2`` or ``7.0.2.1M``."""

    major: int
    minor: int
    feature: int
    fix: int
    suffix: Suffix

    def __post_init__(self) -> None:
        """Refuse a suffix before 7.0."""
        if self.major < _NEW_FORMAT_FROM and self.suffix:
            raise VcoVersionError(f"{self}: versions before 7.0 have no suffix")

    @classmethod
    def parse(cls, text: str) -> Self:
        """The version *text* names; VcoVersionError when it is not one."""
        found = _VERSION.fullmatch(text)
        if found is None:
            raise VcoVersionError(f"{text!r} is not a VCO version a.b.c.d[F|M]")
        suffix = _SUFFIXES[found[5]]
        return cls(int(found[1]), int(found[2]), int(found[3]), int(found[4]), suffix)

    @override
    def __str__(self) -> str:
        """The version as the VCO writes it."""
        return f"{self.major}.{self.minor}.{self.feature}.{self.fix}{self.suffix}"

    def has_features_of(self, release: FeatureRelease) -> bool:
        """Whether this version has every feature of *release*.

        An M version has those of the feature release before it, which is at or past
        *release* exactly when *release* is before this version's ``a.b.c``.
        """
        if self.major < _NEW_FORMAT_FROM:
            return FeatureRelease(self.major, self.minor) >= release
        line = FeatureRelease(self.major, self.minor, self.feature)
        return release < line if self.suffix == "M" else release <= line


@dataclass(frozen=True)
class Availability:
    """The VCO versions an API method is in: from ``since`` up to ``removed_in``."""

    since: FeatureRelease | None = None
    """The first feature release with the method; None for every version."""
    removed_in: FeatureRelease | None = None
    """The first feature release without the method; None while it is still present."""

    def __post_init__(self) -> None:
        """Refuse a bound at or before 5.2, and a ``removed_in`` not after ``since``."""
        for bound in (self.since, self.removed_in):
            if bound is not None and bound <= OLDEST_SUPPORTED:
                raise VcoVersionError(
                    f"bound {bound}: pyvelo supports nothing before "
                    f"{OLDEST_SUPPORTED}, so the bound holds in every version"
                )
        if (
            self.since is not None
            and self.removed_in is not None
            and self.removed_in <= self.since
        ):
            raise VcoVersionError(
                f"removed in {self.removed_in}, not after since {self.since}"
            )

    def includes(self, version: VcoVersion) -> bool:
        """Whether a VCO of *version* has the method."""
        return (self.since is None or version.has_features_of(self.since)) and (
            self.removed_in is None or not version.has_features_of(self.removed_in)
        )

    def overlap(self, other: "Availability") -> "Availability":
        """The versions both cover: the later ``since``, the earlier ``removed_in``.

        VcoVersionError when the two share no version.
        """
        sinces = [r for r in (self.since, other.since) if r is not None]
        removals = [r for r in (self.removed_in, other.removed_in) if r is not None]
        since, removed_in = max(sinces, default=None), min(removals, default=None)
        if since is not None and removed_in is not None and removed_in <= since:
            raise VcoVersionError(f"{self} and {other} share no version")
        return Availability(since, removed_in)


EVERY_VERSION: Final = Availability()
