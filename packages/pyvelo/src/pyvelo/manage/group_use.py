"""Finding the rules that use an object group, over every profile and edge."""

from collections.abc import Callable, Iterator, Mapping
from functools import partial
from typing import Final, NamedTuple

from pyvelo.client.enums.profiles import GetEnterpriseConfigurationsWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.group_use import stored_uses, wrong_references
from pyvelo.manage.bindings.module_writes import stored_module
from pyvelo.manage.bindings.rules_get import GROUP_KINDS
from pyvelo.manage.markers import references
from pyvelo.manage.model import Profile, Resource, ResourceKey, kind_noun
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.observe import list_edge_configurations, list_profiles
from pyvelo.manage.ownership import is_object_group
from pyvelo.manage.snapshot import (
    MODULE_NAMES,
    RULE_MODULES,
    RuleModule,
    Snapshot,
    edge_rule_modules,
    profile_rule_modules,
    vco_name,
)

_STUCK: Final = (
    "named in its group references but used by none of its rules, so the VCO refuses"
    " to delete"
)
_UNPROTECTED: Final = (
    "used by its rules but missing from its group references, so this module does not"
    " stop a delete"
)

type _Modules = Mapping[str, dict[str, Json]]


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
            return (
                f"{where} {module} settings, where no rule uses the group and only the"
                " stored references name it; any change to those settings clears it:"
                " apply that change before deleting the group"
            )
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


async def group_uses(
    client: VcoClientProtocol, enterprise_id: int, groups: Mapping[str, ResourceKey]
) -> FoundUses:
    """Each rule that uses one of *groups*, given by logical ID, as stored now.

    It lists every profile and edge with its rules; ObserveError if that fails. An
    edge that only lists a group, with no rule that uses it, is not found.
    """
    profiles = await list_profiles(
        client,
        enterprise_id,
        [
            GetEnterpriseConfigurationsWith.MODULES,
            GetEnterpriseConfigurationsWith.REFS,
        ],
    )
    edges = await list_edge_configurations(client, enterprise_id)
    read: list[tuple[ResourceKey, Callable[[], _Modules]]] = [
        *(
            (ResourceKey("Profile", vco_name(row)), partial(profile_rule_modules, row))
            for row in profiles
        ),
        *(
            (ResourceKey("Edge", vco_name(row)), partial(edge_rule_modules, row))
            for row in edges
        ),
    ]
    uses: list[GroupUse] = []
    not_checked: list[NotChecked] = []
    for user, modules in read:
        try:
            stored = stored_uses(modules(), groups)
        except (ValueError, TypeError) as error:
            reason = f"cannot read {kind_noun(user.kind)} {user.name!r}: {error}"
            not_checked.append(NotChecked(user, reason))
            continue
        uses += (
            GroupUse(groups[use.logical_id], user, use.module, use.segment, use.rule)
            for use in stored
        )
    return FoundUses(tuple(uses), tuple(not_checked))


def wrong_references_told(
    snapshot: Snapshot, user: ResourceKey, module: RuleModule
) -> str | None:
    """The groups *user*'s *module* refers to or uses, but not both; None for none."""
    row = stored_module(snapshot, user, module)
    if not is_dict(row):
        return None
    names = Names.of(snapshot)
    groups = {
        logical_id: f"{kind_noun(group.kind)} {name}"
        for group in GROUP_KINDS
        for logical_id, name in group.names(names).items()
    }
    wrong = wrong_references(module, row, groups)
    told = [
        f"{what}: {', '.join(sorted(groups[logical_id] for logical_id in found))}"
        for what, found in ((_STUCK, wrong.stuck), (_UNPROTECTED, wrong.unprotected))
        if found
    ]
    return "; ".join(told) or None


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
