"""Finding the rules that use an object group, over every profile and edge."""

import asyncio
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Final, NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import Json
from pyvelo.manage.bindings.group_use import stored_uses
from pyvelo.manage.markers import references
from pyvelo.manage.model import Profile, Resource, ResourceKey, kind_noun
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.observe import (
    ObserveError,
    list_edges,
    list_profiles,
    read_edge_rules,
    read_profile,
)
from pyvelo.manage.ownership import Kind, is_object_group
from pyvelo.manage.snapshot import MODULE_NAMES, RULE_MODULES, RuleModule, vco_name

_AT_ONCE: Final = 4
_READS_IN_5_SECONDS: Final = 30
"""Leaves room, under the VCO's limit, for the calls that follow the lookup."""


class GroupUse(NamedTuple):
    """A rule that uses an object group, and the profile or edge that has the rule."""

    group: ResourceKey
    user: ResourceKey
    module: RuleModule
    segment: str | None
    rule: str | None
    """The rule's name, "" when it has none; None when no rule names the group."""

    @property
    def text(self) -> str:
        """The profile or edge and the rule, as a person reads it."""
        own = " its own" if self.user.kind == "Edge" else ""
        module = MODULE_NAMES[self.module]
        where = f"{kind_noun(self.user.kind)} {self.user.name}:{own}"
        if self.rule is None:
            return f"{where} {module} settings, in no rule that can be named"
        segment = self.segment
        inside = "" if segment in {None, GLOBAL_SEGMENT} else f" in segment {segment}"
        named = f'rule "{self.rule}"' if self.rule else "rule without a name"
        return f"{where} {module} {named}{inside}"


class NotChecked(NamedTuple):
    """A profile or edge that could not be read, so its rules are not known."""

    user: ResourceKey
    reason: str
    """Why, with the name of the profile or edge."""


class FoundUses(NamedTuple):
    """The uses found, and what could not be read."""

    uses: tuple[GroupUse, ...]
    not_checked: tuple[NotChecked, ...]


_now = time.monotonic
_pause = asyncio.sleep


@dataclass
class _Pace:
    """Spaces reads: a few at once, and a limited number in each 5 seconds."""

    _gate: asyncio.Semaphore = field(
        default_factory=lambda: asyncio.Semaphore(_AT_ONCE)
    )
    _next: float = 0.0

    async def run[T](self, read: Callable[[], Awaitable[T]]) -> T:
        async with self._gate:
            now = _now()
            start = max(now, self._next)
            self._next = start + 5 / _READS_IN_5_SECONDS
            await _pause(start - now)
            return await read()


async def group_uses(
    client: VcoClientProtocol, enterprise_id: int, groups: Mapping[str, ResourceKey]
) -> FoundUses:
    """Each rule that uses one of *groups*, given by logical ID, as stored now.

    It reads every profile and every edge; ObserveError if they cannot be listed.
    """
    pace = _Pace()
    profiles = await list_profiles(client, enterprise_id)
    edges = await list_edges(client, enterprise_id)

    async def look(
        kind: Kind,
        row: Mapping[str, Json],
        read: Callable[[], Awaitable[Mapping[str, dict[str, Json]]]],
    ) -> FoundUses:
        user = ResourceKey(kind, vco_name(row))
        try:
            modules = await pace.run(read)
        except ObserveError as error:
            return FoundUses((), (NotChecked(user, str(error)),))
        found = stored_uses(modules, groups)
        return FoundUses(
            tuple(
                GroupUse(
                    groups[use.logical_id], user, use.module, use.segment, use.rule
                )
                for use in found
            ),
            (),
        )

    async def profile_modules(row: Mapping[str, Json]) -> Mapping[str, dict[str, Json]]:
        return (await read_profile(client, row, enterprise_id)).modules

    def look_at_profile(row: Mapping[str, Json]) -> Awaitable[FoundUses]:
        return look("Profile", row, lambda: profile_modules(row))

    def look_at_edge(row: Mapping[str, Json]) -> Awaitable[FoundUses]:
        return look("Edge", row, lambda: read_edge_rules(client, row, enterprise_id))

    found = await asyncio.gather(
        *map(look_at_profile, profiles), *map(look_at_edge, edges)
    )
    return FoundUses(
        tuple(use for each in found for use in each.uses),
        tuple(missed for each in found for missed in each.not_checked),
    )


def stated_uses(user: ResourceKey, value: Resource) -> Iterator[GroupUse]:
    """Each use of a group by a rule of *value*, the settings of *user*."""
    if not isinstance(value, Profile):
        return
    for segment, settings in value.segments.items():
        for module in RULE_MODULES:
            in_firewall = module == "firewall"
            rules = settings.firewall if in_firewall else settings.business_policy
            for rule in rules:
                for named in references(rule):
                    if is_object_group(named.kind):
                        yield GroupUse(named, user, module, segment, rule.name)
