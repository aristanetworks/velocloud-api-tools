"""Which stored rules use an object group, by the group's logical ID.

It reads the rules as stored, so a rule that the engine cannot read counts as well.
"""

from collections.abc import Collection, Iterator, Mapping
from typing import Final, NamedTuple

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.bindings.helpers import as_object, embedded_segment_name, module_refs
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, SIDE_KEYS
from pyvelo.manage.snapshot import RULE_MODULES, RuleModule

_MATCH_KEYS: Final = frozenset(
    group.key(keys) for group in GROUP_KINDS for keys in SIDE_KEYS.values()
)


class StoredUse(NamedTuple):
    """One use of a group: by a rule, or by a module whose rules do not show it."""

    logical_id: str
    module: RuleModule
    segment: str | None
    """The segment the rule is in; None when it is in none."""
    rule: str | None
    """The rule's name, "" when it has none; None when no rule names the group.

    Then only the module's own list of groups does.
    """


def _rules(
    value: Json, segment: str | None
) -> Iterator[tuple[str | None, dict[str, Json]]]:
    """Each object under *value* that has a match, with the segment it lies in."""
    if is_list(value):
        for item in value:
            yield from _rules(item, segment)
    elif is_dict(value):
        inside = embedded_segment_name(value) or segment
        if is_dict(value.get("match")):
            yield inside, value
        for item in value.values():
            yield from _rules(item, inside)


def _listed(row: Mapping[str, Json]) -> set[str]:
    """The logical ID of each group that module *row*'s references name."""
    return {
        str(ref.get("logicalId"))
        for group in GROUP_KINDS
        for ref in module_refs(row, group.ref)
    }


def stored_uses(
    modules: Mapping[str, dict[str, Json]], groups: Collection[str]
) -> Iterator[StoredUse]:
    """Each use of a group in *groups*, by logical ID, in one object's *modules*."""
    for module in RULE_MODULES:
        row = modules.get(module, {})
        found = list[StoredUse]()
        for segment, rule in _rules(row.get("data"), None):
            match = as_object(rule.get("match"))
            named = [match.get(key) for key in _MATCH_KEYS]
            stored_name = rule.get("name")
            name = stored_name if isinstance(stored_name, str) else ""
            found += (StoredUse(g, module, segment, name) for g in groups if g in named)
        yield from dict.fromkeys(found)
        shown = {use.logical_id for use in found}
        for logical_id in sorted(_listed(row) & set(groups) - shown):
            yield StoredUse(logical_id, module, None, None)


class WrongReferences(NamedTuple):
    """The groups, by logical ID, on which a module's references and rules disagree."""

    stuck: frozenset[str]
    """Referenced but used by no rule, so the VCO refuses their delete."""
    unprotected: frozenset[str]
    """Used by a rule but not referenced, so the module does not stop their delete."""


def wrong_references(
    module: RuleModule, row: dict[str, Json], groups: Collection[str]
) -> WrongReferences:
    """Which of *groups* only the references, or only the rules, of *row* name."""
    uses = list(stored_uses({module: row}, groups))
    used = frozenset(use.logical_id for use in uses if use.rule is not None)
    stuck = frozenset(use.logical_id for use in uses if use.rule is None)
    return WrongReferences(stuck, used - _listed(row))
