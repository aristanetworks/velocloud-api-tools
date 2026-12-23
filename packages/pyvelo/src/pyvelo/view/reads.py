"""The configurations of a tenant's edges or profiles, each read once and then kept."""

import asyncio
from collections import defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Literal, final

from pyvelo.core.json import Json
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.snapshot import vco_name
from pyvelo.view.answer import Unseen, shown_name
from pyvelo.view.layers import Subject
from pyvelo.view.sections import Sections

type ReadKind = Literal["edge", "profile"]


@dataclass(frozen=True)
class _Kept:
    """What was read of an edge or a profile, in sections, and when."""

    sections: Sections
    read_at: datetime


@final
class Reads:
    """The edges or the profiles of a tenant, by name."""

    def __init__(
        self,
        kind: ReadKind,
        rows: Sequence[Mapping[str, Json]],
        read: Callable[[Mapping[str, Json]], Awaitable[Subject]],
        clock: Callable[[], datetime],
    ) -> None:
        """Read one of *rows* with *read* when its name is asked for."""
        self.kind: ReadKind = kind
        self.names = list(dict.fromkeys(map(vco_name, rows)))
        self._rows = rows
        self._read = read
        self._clock = clock
        self._kept: dict[str, _Kept] = {}
        self._locks: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    def __contains__(self, name: str) -> bool:
        """Whether *name* has been read."""
        return name in self._kept

    def label(self, name: str) -> str:
        """How an answer names the one called *name*."""
        return f"{self.kind} {shown_name(name)}"

    async def get(self, name: str) -> _Kept | Unseen:
        """What is kept of *name*, read now if need be; a failed read is not kept."""
        async with self._locks[name]:
            if name in self._kept:
                return self._kept[name]
            where = self.label(name)
            found = [row for row in self._rows if vco_name(row) == name]
            if len(found) != 1:
                reason = f"{len(found)} are listed with this name"
                return Unseen(where, reason, "failed")
            try:
                subject = await self._read(found[0])
            except ObserveError as error:
                return Unseen(where, str(error), "failed")
            self._kept[name] = _Kept(Sections(subject), self._clock())
            return self._kept[name]
