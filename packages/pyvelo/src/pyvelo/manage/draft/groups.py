"""What a draft tells of the rules that use an object group."""

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Final, override

from pyvelo.manage.bindings.unreadable_rules import UnreadableRule
from pyvelo.manage.changes import indented
from pyvelo.manage.draft.loading import REOPEN, label_of
from pyvelo.manage.group_use import FoundUses, GroupUse, NotChecked, stated_uses
from pyvelo.manage.model import Resource, ResourceKey
from pyvelo.manage.plan import resource_order

_REMOVED: Final = (
    "; this draft removes that rule: apply the removal alone, then delete the group in"
    " a new draft"
)


@dataclass(frozen=True)
class GroupUsers:
    """The rules that use an object group, as the VCO holds them now."""

    group: ResourceKey
    uses: tuple[GroupUse, ...]
    """Each rule, with the profile or edge that has it."""
    not_checked: tuple[NotChecked, ...]
    """Each profile or edge that could not be read, so can use the group unseen."""
    unsent_edits: bool
    """Whether the draft has edits that are not sent, which this leaves out."""

    @override
    def __str__(self) -> str:
        """The rules, then what could not be read."""
        label = label_of(self.group)
        if self.uses:
            lines = [f"{label} is used by", *indented(use.text for use in self.uses)]
        elif self.not_checked:
            lines = [f"{label}: no use found, but not everything could be read"]
        else:
            lines = [f"{label}: no rule uses it"]
        if self.not_checked:
            lines += [
                "not checked",
                *indented(each.reason for each in self.not_checked),
            ]
        if self.unsent_edits:
            lines.append("this is what the VCO holds now, without the draft's edits")
        return "\n".join(lines)


def uses_left(
    deleted: Collection[ResourceKey],
    before: Mapping[ResourceKey, Resource],
    after: Mapping[ResourceKey, Resource],
    stored: Iterable[GroupUse] = (),
) -> tuple[GroupUse, ...]:
    """The uses of *deleted* groups that remain once a draft is applied.

    *before* and *after* are the objects as the draft read them and as it leaves
    them; a *stored* use goes only when the first shows it and the second does not.
    """
    had = {use for key, value in before.items() for use in stated_uses(key, value)}
    has = [use for key, value in after.items() for use in stated_uses(key, value)]
    ended = had.difference(has)
    left = [*(use for use in stored if use not in ended), *has]
    blocking = dict.fromkeys(use for use in left if use.group in deleted)
    return tuple(sorted(blocking, key=lambda use: resource_order(use.group)))


def delete_refusals(
    left: Iterable[GroupUse],
    found: FoundUses,
    before: Mapping[ResourceKey, Resource],
    dropped: Mapping[ResourceKey, Collection[UnreadableRule]],
) -> tuple[str, ...]:
    """Why groups cannot be deleted: rules *left* that use them, or unread objects.

    A use left that *before*, what the draft read, shows and that is not *found* any
    more tells that someone changed the profile. *dropped* is the unreadable rules that
    the draft removes, by profile: they still use the group until that is applied.
    """
    going = {
        (user, rule.module, rule.segment, rule.name or "")
        for user, rules in dropped.items()
        for rule in rules
    }
    read = {use for key, value in before.items() for use in stated_uses(key, value)}
    known = read.difference(found.uses)
    unread = {missed.user for missed in found.not_checked}
    told = [
        f"{label_of(use.user)}: changed {REOPEN}"
        if use in known and use.user not in unread
        else f"{label_of(use.group)}: not deleted while in use by {use.text}"
        + (_REMOVED if (use.user, use.module, use.segment, use.rule) in going else "")
        for use in left
    ]
    told += (
        f"no group is deleted while an object is not checked: {missed.reason}"
        for missed in found.not_checked
    )
    return tuple(dict.fromkeys(told))
