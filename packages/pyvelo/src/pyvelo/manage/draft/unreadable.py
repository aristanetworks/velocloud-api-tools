"""The rules of a draft that cannot be read: each can only be removed."""

import json
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, final, override

from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.business_policy_get import BUSINESS_POLICY
from pyvelo.manage.bindings.firewall_get import FIREWALL
from pyvelo.manage.bindings.module_writes import module_changed
from pyvelo.manage.bindings.unreadable_rules import (
    UnreadableRule,
    on_deleted_groups,
)
from pyvelo.manage.changes import Change
from pyvelo.manage.draft.fields import DraftError
from pyvelo.manage.draft.loading import OPEN_NEW, REOPEN, label_of
from pyvelo.manage.draft.nodes import Items, Section, as_items
from pyvelo.manage.draft.planning import DraftPlan, sent_calls
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.snapshot import (
    MODULE_NAMES,
    RuleModule,
    Snapshot,
)
from pyvelo.manage.steps import Write

_SETTINGS: Final[Mapping[RuleModule, str]] = {
    "firewall": FIREWALL.field,
    "QOS": BUSINESS_POLICY.field,
}
"""The setting that holds each module's rules."""


@final
class UnreadableRuleHandle:
    """A rule that pyvelo cannot read, so it can be removed but not edited."""

    __slots__: tuple[str, ...] = ("__list__", "__rule__")

    def __init__(self, rules: Items, rule: UnreadableRule, /) -> None:
        """View *rule*, one of those in *rules*."""
        self.__list__ = rules
        self.__rule__ = rule

    @property
    def position(self) -> int:
        """Where the VCO has the rule in the list, from 1."""
        return self.__rule__.position

    @property
    def name(self) -> str | None:
        """The rule's name; None when it has none."""
        return self.__rule__.name

    @property
    def reason(self) -> str:
        """Why it cannot be read."""
        return self.__rule__.reason

    @property
    def stored(self) -> Mapping[str, Json]:
        """The rule as the VCO stores it."""
        return self.__rule__.stored

    def remove(self) -> None:
        """Remove the rule; traffic it matched goes on to the rules below it."""
        left = self.__list__.unreadable
        if not any(rule is self.__rule__ for rule in left):
            raise DraftError(
                f"{self.__list__.where} rule {self.position} is not one of the rules"
                " to remove: it was removed, or the rules were read again"
            )
        self.__list__.unreadable = [r for r in left if r is not self.__rule__]
        self.__list__.dropped.append(self.__rule__)

    @override
    def __repr__(self) -> str:
        """The list it is in, then what printing it shows."""
        return f"<{self.__list__.where} {self}>"

    @override
    def __str__(self) -> str:
        """Its place, whether a firewall rule allows or denies, and why."""
        return str(self.__rule__)


@dataclass(frozen=True)
class RemovedRule(Change):
    """A rule removed that could not be read; *before* is the rule as stored."""

    reason: str = field(kw_only=True)
    """Why it could not be read."""

    @override
    def __str__(self) -> str:
        """That it is removed and why it cannot be read, then its stored data."""
        stored = json.dumps(self.before, ensure_ascii=False)
        return (
            f"- {self.setting}, which cannot be read: {self.reason}\n"
            f"  as stored: {stored}"
        )


def _lists(profile: Section) -> Iterator[tuple[str, RuleModule, Items]]:
    """Each segment's rule lists of *profile*, with the segment and the module."""
    for segment in as_items(profile.nodes["segments"]).held:
        if isinstance(segment, Section):
            for module, setting in _SETTINGS.items():
                yield segment.name, module, as_items(segment.nodes[setting])


def any_rules_held(held: Iterable[FieldPath]) -> bool:
    """Whether *held*, the paths that could not be read, has a list of rules."""
    settings = set(_SETTINGS.values())
    return any(not settings.isdisjoint(path) for path in held)


def note_unreadable(profile: Section, found: Collection[UnreadableRule]) -> None:
    """Hold in *profile*'s lists the rules *found* in it that cannot be read."""
    for segment, module, rules in _lists(profile):
        rules.dropped = []
        rules.unreadable = [
            r for r in found if (r.segment, r.module) == (segment, module)
        ]


def dropped_rules(profile: Section) -> tuple[UnreadableRule, ...]:
    """The rules removed from *profile* that cannot be read."""
    return tuple(rule for *_, rules in _lists(profile) for rule in rules.dropped)


def rules_left(profile: Section) -> Iterator[UnreadableRule]:
    """The rules that cannot be read and are not removed from *profile*."""
    for *_, rules in _lists(profile):
        yield from rules.unreadable


@dataclass(frozen=True)
class Removal:
    """The rules that one write takes out of a module of a profile."""

    profile: ResourceKey
    module: RuleModule
    rules: tuple[UnreadableRule, ...]

    @property
    def write(self) -> Write:
        """The step that sends it."""
        return Write(self.profile, self.module, (), "build", removes=self.rules)

    def _named(self, segment: str, position: int) -> str:
        """The rule at *position* of *segment*, as the plan names it."""
        inside = "" if segment == GLOBAL_SEGMENT else f" of segment {segment}"
        return f"{_SETTINGS[self.module]} rule {position}{inside}"

    @property
    def changes(self) -> Iterator[Change]:
        """Each rule removed."""
        for rule in self.rules:
            yield RemovedRule(
                label_of(self.profile),
                self._named(rule.segment, rule.position),
                dict(rule.stored),
                ABSENT,
                reason=rule.reason,
            )

    @property
    def notes(self) -> Iterator[str]:
        """What becomes of the traffic each rule matched."""
        for rule in self.rules:
            yield (
                f"{label_of(self.profile)}: traffic that"
                f" {self._named(rule.segment, rule.position)} matched now goes on to"
                " the rules below it"
            )

    def refusals(
        self, read: Snapshot, now: Snapshot, left: Iterable[UnreadableRule]
    ) -> Iterator[str]:
        """Why it cannot be sent: *now* is a later reading than *read*.

        *left* is what the draft lists as unreadable and does not remove.
        """
        label, module = label_of(self.profile), self.module
        if module_changed(read, now, self.profile, module, refs=False):
            yield f"{label}: {MODULE_NAMES[module]} changed {REOPEN}"
            return
        removed = {(rule.segment, rule.position) for rule in self.rules}
        listed = {(r.segment, r.position) for r in left if r.module == module}
        wire = now.profiles[self.profile.name]
        for at in on_deleted_groups(wire, module, Names.of(now)):
            if at in removed:
                continue
            if at[0] != GLOBAL_SEGMENT:
                advice = "a draft cannot remove it there"
            elif at in listed:
                advice = "remove it too"
            else:
                advice = f"{OPEN_NEW} to remove it too"
            yield (
                f"{label}: {self._named(*at)} names a deleted group, and the VCO"
                f" refuses to save the rules with it; {advice}"
            )


def removals(
    dropped: Mapping[ResourceKey, Collection[UnreadableRule]],
) -> tuple[Removal, ...]:
    """*dropped*, the rules removed from each profile, by the write that sends them."""
    return tuple(
        Removal(key, module, chosen)
        for key, rules in dropped.items()
        for module in _SETTINGS
        if (chosen := tuple(rule for rule in rules if rule.module == module))
    )


def with_removals(plan: DraftPlan, sent: Collection[Removal]) -> DraftPlan:
    """*plan*, with the removals *sent* before the rest of it."""
    calls = sent_calls(removal.write for removal in sent).lines
    return replace(
        plan,
        changes=(*(c for removal in sent for c in removal.changes), *plan.changes),
        calls=(*calls, *plan.calls),
        notes=(*(n for removal in sent for n in removal.notes), *plan.notes),
    )
