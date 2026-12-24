"""Firewall rule comments: the VCO's kept where the files leave them out, only added."""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Final

from pyvelo.core.json import Json, Value, dig, is_dict, is_list
from pyvelo.manage.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.manage.flatten import FieldPath, Flat, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.location import Location
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import (
    COMMENTS_ONLY_ADDED,
    FirewallRule,
    Profile,
    only_adds,
)

_FIREWALL: Final = "firewall"
_COMMENTS: Final = "comments"


class CommentsRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """A run that would drop or reorder a rule's comments, or that lacks an author."""


def _rule_path(segment: str, rule: FirewallRule) -> FieldPath:
    return (*Location(_FIREWALL, segment).path, rule.name)


def _is_rule(key: ResourceKey, path: FieldPath) -> bool:
    at = Location.of(path)
    return (
        key.kind == "Profile"
        and at is not None
        and at.name == _FIREWALL
        and len(path) == len(at.path) + 1
    )


def _messages(leaf: Value) -> tuple[str, ...]:
    """The comments a rule's leaf states; none when it states none or is absent."""
    found = leaf.get(_COMMENTS) if is_dict(leaf) else None
    return tuple(m for m in found if isinstance(m, str)) if is_list(found) else ()


def _rules(profile: Profile) -> Iterator[tuple[FieldPath, tuple[str, ...] | None]]:
    for name, segment in profile.segments.items():
        for rule in segment.firewall:
            yield _rule_path(name, rule), rule.comments


def _kept(rule: FirewallRule, seen: Flat, segment: str) -> FirewallRule:
    held = _messages(seen.leaves.get(_rule_path(segment, rule)))
    return rule.model_copy(update={"comments": held}) if held else rule


def with_comments_kept(profile: Profile, seen: Flat | None) -> Profile:
    """*profile* with each rule that leaves comments out given the VCO's."""
    if seen is None:
        return profile
    segments = dict(profile.segments)
    for name, segment in profile.segments.items():
        rules = tuple(
            r if r.comments is not None else _kept(r, seen, name)
            for r in segment.firewall
        )
        if rules != segment.firewall:
            segments[name] = segment.model_copy(update={_FIREWALL: rules})
    if segments == profile.segments:
        return profile
    return profile.model_copy(update={"segments": segments})


def _with_messages(leaf: dict[str, Json], messages: tuple[str, ...]) -> dict[str, Json]:
    kept = {k: v for k, v in leaf.items() if k != _COMMENTS}
    return {**kept, _COMMENTS: list(messages)} if messages else kept


def _previous_messages(
    wanted: tuple[str, ...] | None, held: tuple[str, ...]
) -> tuple[str, ...] | None:
    """The VCO's comments where the files leave them out or list more after them."""
    if wanted is None or (len(held) < len(wanted) and only_adds(held, wanted)):
        return held
    return None


def with_previous_comments(
    previous: Mapping[ResourceKey, Flat],
    desired: Documents,
    observed: Mapping[ResourceKey, Flat],
) -> dict[ResourceKey, Flat]:
    """*previous* with the VCO's comments on each rule that leaves them out.

    Also where the VCO's start the files' list: the rest then compares as a change.
    """
    taken = dict(previous)
    for key, flat in previous.items():
        stated, seen = desired.get(key), observed.get(key)
        if not isinstance(stated, Profile) or seen is None:
            continue
        leaves = dict(flat.leaves)
        for path, wanted in _rules(stated):
            held = _previous_messages(wanted, _messages(seen.leaves.get(path)))
            leaf = leaves.get(path)
            if held is not None and is_dict(leaf):
                leaves[path] = _with_messages(leaf, held)
        if leaves != flat.leaves:
            taken[key] = replace(flat, leaves=leaves)
    return taken


def _states_comments(stated: Json, path: FieldPath) -> bool:
    """Whether the files' document *stated* lists the rule at *path* with comments."""
    rules = dig(stated, *path[:-1])
    name = path[-1]
    if not is_list(rules):
        return True
    found = next((r for r in rules if is_dict(r) and r.get("name") == name), None)
    return not is_dict(found) or _COMMENTS in found


def unmanaged_dropped(
    key: ResourceKey, stated: Json, observed: Mapping[FieldPath, Value]
) -> dict[FieldPath, Value]:
    """*observed* without the comments of each rule *stated* lists without them."""
    return {
        path: _with_messages(value, ())
        if _is_rule(key, path) and is_dict(value) and not _states_comments(stated, path)
        else value
        for path, value in observed.items()
    }


def only_adds_message(key: ResourceKey, path: FieldPath) -> str:
    """The refusal of the rule at *path* of *key* for dropping a comment."""
    return f"{key.label} {render_path(path)}: {COMMENTS_ONLY_ADDED}"


def drops_comments(key: ResourceKey, change: FieldChange) -> bool:
    """Whether writing *change* would drop, reword or reorder a rule's comments."""
    return (
        _is_rule(key, change.path)
        and is_dict(change.desired)
        and not only_adds(_messages(change.observed), _messages(change.desired))
    )


def _written(
    comparisons: Iterable[ResourceComparison],
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    for comparison in comparisons:
        for change in comparison.changes:
            if change.outcome is FieldOutcome.APPLY and _is_rule(
                comparison.key, change.path
            ):
                yield comparison.key, change


def check_comments(comparisons: Iterable[ResourceComparison]) -> None:
    """Refuses each rule written whose comments do not start with the VCO's."""
    refused = [
        only_adds_message(key, change.path)
        for key, change in _written(comparisons)
        if drops_comments(key, change)
    ]
    if refused:
        raise CommentsRefused("\n".join(refused))


def comments_added(
    comparisons: Iterable[ResourceComparison],
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    """Each change written that adds a comment to a rule."""
    for key, change in _written(comparisons):
        if len(_messages(change.desired)) > len(_messages(change.observed)):
            yield key, change


def adds_comments(
    comparisons: Iterable[ResourceComparison], scheduled: Collection[ResourceKey]
) -> bool:
    """Whether a rule written for a *scheduled* resource adds a comment."""
    return any(key in scheduled for key, _ in comments_added(comparisons))
