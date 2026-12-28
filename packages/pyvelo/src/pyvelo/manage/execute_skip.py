"""What a run says of a module write that the VCO skipped over a stale version."""

from collections.abc import Iterator, Mapping
from typing import Final, get_args

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.group_use import wrong_references
from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.module_writes import module_changed, stored_module
from pyvelo.manage.bindings.rules_get import GROUP_KINDS, GROUP_REFS
from pyvelo.manage.model import ResourceKey, kind_noun
from pyvelo.manage.snapshot import (
    MODULE_NAMES,
    RULE_MODULES,
    Module,
    RuleModule,
    Snapshot,
)
from pyvelo.manage.steps import Write

_EDGE_SOURCES: Final[tuple[Module, ...]] = get_args(Module.__value__)
_STUCK: Final = (
    "named in its group references but used by none of its rules, so the VCO refuses"
    " to delete"
)
_UNPROTECTED: Final = (
    "used by its rules but missing from its group references, so this module does not"
    " stop a delete"
)


def module_label(step: Write) -> str:
    """The module *step* writes and whose it is, as a person reads it."""
    return f"{MODULE_NAMES[step.source]} of {step.resource.label}"


def _edges_changed(before: Snapshot, after: Snapshot, profile: str) -> list[str]:
    return [
        name
        for name, edge in sorted(before.edges.items())
        if edge.profile is not None
        and edge.profile.record["name"] == profile
        and any(
            module_changed(before, after, ResourceKey("Edge", name), source)
            for source in _EDGE_SOURCES
        )
    ]


def _wrong_groups(
    snapshot: Snapshot, user: ResourceKey, module: RuleModule
) -> Iterator[str]:
    """The groups that *user*'s *module* refers to or uses, but not both."""
    row = stored_module(snapshot, user, module)
    if not is_dict(row):
        return
    names = Names.of(snapshot)
    groups = {
        logical_id: f"{kind_noun(group.kind)} {name}"
        for group in GROUP_KINDS
        for logical_id, name in group.names(names).items()
    }
    wrong = wrong_references(module, row, groups)
    for what, found in ((_STUCK, wrong.stuck), (_UNPROTECTED, wrong.unprotected)):
        if found:
            yield f"{what}: {', '.join(sorted(groups[each] for each in found))}"


def _groups_told(
    user: ResourceKey, module: RuleModule, after: Snapshot | Exception
) -> Iterator[str]:
    """What is wrong with the group references, if anything, and what corrects it."""
    if isinstance(after, Exception):
        found = ["its group references could not be checked"]
    else:
        found = [*_wrong_groups(after, user, module)]
    if found:
        yield from found
        yield (
            "to correct the group references, save any change to that"
            f" {MODULE_NAMES[module]}: run again if the files still have a change for"
            " it, or make the draft's change again in a new draft"
        )


def needs_reading(step: Write) -> bool:
    """Whether a new reading can tell more of what skipping *step* changed."""
    return step.resource.kind == "Profile" or step.source in RULE_MODULES


def _stored(step: Write, before: Snapshot, refs: Mapping[str, Json] | None) -> str:
    """What the VCO stored of the *refs* sent with *step*, although it skipped it."""
    if step.source not in RULE_MODULES:
        return "" if refs is None else " but stored the refs sent"
    told = " but updated its group references from the rules sent"
    if refs is None:
        return told
    held = as_object(stored_module(before, step.resource, step.source)).get("refs")
    others = (refs.keys() | as_object(held).keys()) - GROUP_REFS
    return f"{told}, and stored the other references sent" if others else told


def skipped_told(
    step: Write,
    before: Snapshot,
    after: Snapshot | Exception | None,
    *,
    refs: Mapping[str, Json] | None,
) -> str:
    """What skipping *step*, sent with *refs* or none, did and did not change.

    *after* is the new reading, or why it failed; None when `needs_reading` is False.
    """
    key, source = step.resource, step.source
    told = [
        f"{module_label(step)} changed outside the run as it was written",
        f"the VCO skipped the data{_stored(step, before, refs)}",
    ]
    if key.kind == "Profile":
        told.append("edges on the profile may have changed all the same")
    if isinstance(after, Exception):
        told.append(str(after))
    elif (
        after is not None
        and key.kind == "Profile"
        and (edges := _edges_changed(before, after, key.name))
    ):
        told.append(f"now read differently: {', '.join(edges)}")
    if after is not None and source in RULE_MODULES:
        told += _groups_told(key, source, after)
    return "; ".join(told)
