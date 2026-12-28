"""A profile's rules that cannot be read, and its rules as stored without some."""

from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from typing import Final, override

from pyvelo.core.json import Json, is_dict, same_json
from pyvelo.manage.bindings.backhaul_refs import backhaul_refs
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.bindings.business_policy_get import policy_rule_reads
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.firewall_get import firewall_rule_reads
from pyvelo.manage.bindings.helpers import (
    as_list,
    as_object,
    embedded_segment_name,
    rows_at,
)
from pyvelo.manage.bindings.put_helpers import with_module
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, SIDE_KEYS
from pyvelo.manage.bindings.rules_put import drop_unused_group_refs
from pyvelo.manage.snapshot import ProfileWire, RuleModule

RULE_LISTS: Final[Mapping[RuleModule, str]] = {"firewall": "outbound", "QOS": "rules"}
"""The key of a segment's rules in each module."""


@dataclass(frozen=True)
class UnreadableRule:
    """A stored rule that cannot be read: where it is, why, and its data."""

    module: RuleModule
    segment: str
    position: int
    """Its place among the segment's rules, from 1."""
    reason: str
    stored: Mapping[str, Json]

    @property
    def name(self) -> str | None:
        """The rule's name; None when it has none."""
        name = self.stored.get("name")
        return name if isinstance(name, str) else None

    @override
    def __str__(self) -> str:
        """Its place, whether a firewall rule allows or denies, and why."""
        verdict = as_object(self.stored.get("action")).get("allow_or_deny")
        shown = f" ({verdict})" if isinstance(verdict, str) else ""
        return f"rule {self.position}{shown}: {self.reason}"


def _reasons[T](
    reads: Read[dict[str, Read[list[Read[T]]]]],
) -> dict[str, list[str | None]]:
    """Why each rule of *reads* cannot be read, by segment; None for one that can."""
    if isinstance(reads, Unrepresentable):
        return {}
    return {
        segment: [r.reason if isinstance(r, Unrepresentable) else None for r in rules]
        for segment, rules in reads.items()
        if not isinstance(rules, Unrepresentable)
    }


def unreadable_rules(wire: ProfileWire, names: Names) -> Iterator[UnreadableRule]:
    """Each rule of *wire* that cannot be read, by module, segment and place."""
    found: dict[RuleModule, dict[str, list[str | None]]] = {
        "firewall": _reasons(firewall_rule_reads(wire, names)),
        "QOS": _reasons(policy_rule_reads(wire, names)),
    }
    for module, segments in found.items():
        stored = stored_rules(wire.modules[module], module)
        for segment, reasons in segments.items():
            rules = zip(stored[segment], reasons, strict=True)
            for position, (row, reason) in enumerate(rules, 1):
                if reason is not None and is_dict(row):
                    yield UnreadableRule(module, segment, position, reason, row)


def stored_rules(row: Mapping[str, Json], module: RuleModule) -> dict[str, list[Json]]:
    """The rules in *row*, the stored *module*, by segment name."""
    return {
        name: as_list(entry.get(RULE_LISTS[module]))
        for entry in rows_at(row.get("data"), "segments")
        if (name := embedded_segment_name(entry)) is not None
    }


def without_rules(
    wire: ProfileWire, module: RuleModule, removed: Collection[UnreadableRule]
) -> ProfileWire:
    """*wire* less the rules *removed* from *module*, and all others as stored.

    PutError when one of them is not where it was, or not as it was.
    """

    def remove(row: dict[str, Json]) -> None:
        rules = stored_rules(row, module)
        for rule in sorted(removed, key=lambda rule: rule.position, reverse=True):
            held, at = rules.get(rule.segment, []), rule.position - 1
            if at >= len(held) or not same_json(held[at], rule.stored):
                raise PutError(f"rule {rule.position} is no longer the one to remove")
            del held[at]
        drop_unused_group_refs(row)
        if module == "QOS":
            backhaul_refs(wire, row)

    return with_module(wire, module, remove)


def on_deleted_groups(
    wire: ProfileWire, module: RuleModule, names: Names
) -> Iterator[tuple[str, int]]:
    """The segment and place of each rule of *module* that names a deleted group."""
    for segment, rules in stored_rules(wire.modules[module], module).items():
        for position, rule in enumerate(rules, 1):
            match = as_object(as_object(rule).get("match"))
            if any(
                (named := match.get(group.key(keys))) is not None
                and named not in group.names(names)
                for group in GROUP_KINDS
                for keys in SIDE_KEYS.values()
            ):
                yield segment, position
