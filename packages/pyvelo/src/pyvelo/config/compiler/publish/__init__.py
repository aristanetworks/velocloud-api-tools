"""Phase-local request preparation and independent readback."""

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class NoChange[T]:
    """A skipped request with remaining verification obligations."""

    expected: T = field(repr=False)
