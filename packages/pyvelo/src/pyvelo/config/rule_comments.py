"""Firewall rule comments: the VCO's kept where the files leave them out, only added."""

from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Final

from pyvelo.config.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath, Flat, render_path
from pyvelo.config.load import Documents
from pyvelo.config.location import Location
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.profile import COMMENTS_ONLY_ADDED, FirewallRule, Profile
from pyvelo.core.json import Json, Value, is_dict, is_list

_FIREWALL: Final = "firewall"
_COMMENTS: Final = "comments"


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


def _is_prefix(start: tuple[str, ...], messages: tuple[str, ...]) -> bool:
    return messages[: len(start)] == start


def _stated(profile: Profile) -> Iterator[tuple[FieldPath, tuple[str, ...]]]:
    for name, segment in profile.segments.items():
        for rule in segment.firewall:
            if rule.comments is not None:
                yield _rule_path(name, rule), rule.comments


def _kept(rule: FirewallRule, seen: Flat, segment: str) -> FirewallRule:
    if rule.comments is not None:
        return rule
    held = _messages(seen.leaves.get(_rule_path(segment, rule)))
    return rule.model_copy(update={"comments": held}) if held else rule


def with_comments_kept(profile: Profile, seen: Flat | None) -> Profile:
    """*profile* with each rule that leaves comments out given the VCO's."""
    if seen is None:
        return profile
    segments = {
        name: segment.model_copy(
            update={"firewall": tuple(_kept(r, seen, name) for r in segment.firewall)}
        )
        for name, segment in profile.segments.items()
    }
    return profile.model_copy(update={"segments": segments})


def _with_messages(leaf: dict[str, Json], messages: tuple[str, ...]) -> dict[str, Json]:
    kept = {k: v for k, v in leaf.items() if k != _COMMENTS}
    return {**kept, _COMMENTS: list(messages)} if messages else kept


def reappended(
    previous: Mapping[ResourceKey, Flat],
    desired: Documents,
    observed: Mapping[ResourceKey, Flat],
) -> dict[ResourceKey, Flat]:
    """*previous* with the VCO's comments where they start the files' list.

    The files' comments after the VCO's then compare as a change to apply.
    """
    taken = dict(previous)
    for key, flat in previous.items():
        stated, seen = desired.get(key), observed.get(key)
        if not isinstance(stated, Profile) or seen is None:
            continue
        leaves = dict(flat.leaves)
        for path, wanted in _stated(stated):
            held, leaf = _messages(seen.leaves.get(path)), leaves.get(path)
            if len(held) < len(wanted) and _is_prefix(held, wanted) and is_dict(leaf):
                leaves[path] = _with_messages(leaf, held)
        if leaves != flat.leaves:
            taken[key] = replace(flat, leaves=leaves)
    return taken


def _written(
    comparisons: Iterable[ResourceComparison],
) -> Iterator[tuple[ResourceKey, FieldChange]]:
    for comparison in comparisons:
        for change in comparison.changes:
            if (
                change.outcome is FieldOutcome.APPLY
                and _is_rule(comparison.key, change.path)
                and is_dict(change.desired)
            ):
                yield comparison.key, change


class CommentsRefused(Exception):  # noqa: N818 (a refusal, not a failure)
    """Rules a run would write without the VCO's comments first, in order."""


def check_comments(comparisons: Iterable[ResourceComparison]) -> None:
    """Refuses each rule written whose comments do not start with the VCO's."""
    refused = [
        f"{key.label} {render_path(change.path)}: {COMMENTS_ONLY_ADDED}"
        for key, change in _written(comparisons)
        if not _is_prefix(_messages(change.observed), _messages(change.desired))
    ]
    if refused:
        raise CommentsRefused("\n".join(refused))


def adds_comments(
    comparisons: Iterable[ResourceComparison], scheduled: Collection[ResourceKey]
) -> bool:
    """Whether a rule written for a *scheduled* resource adds a comment."""
    return any(
        len(_messages(change.desired)) > len(_messages(change.observed))
        for key, change in _written(comparisons)
        if key in scheduled
    )
