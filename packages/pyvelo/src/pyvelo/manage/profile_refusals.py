"""What a profile change asks for that its write could not do, found before any call.

Unknown name: an application, category or cloud security service there is none of.
Dormant settings: what the VCO keeps for a VPN or cloud security that is off; turning
    it on brings them back, so those the model cannot state would come on unseen.
"""

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from difflib import get_close_matches
from typing import Final, Literal, NamedTuple

from pydantic import BaseModel

from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.cloud_security_get import (
    PROVIDER_REF,
    automated,
    dormant_css_problem,
)
from pyvelo.manage.bindings.cloud_security_put import automated_service
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import (
    as_object,
    device_segments,
    module_data,
    rows_at,
    segment_refs,
)
from pyvelo.manage.bindings.hub_use import HubUse, hub_uses
from pyvelo.manage.bindings.vpn_get import dormant_vpn_problem, hub_services
from pyvelo.manage.compare import FieldOutcome
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.policy import DefaultRuleAction, rule_actions
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import ProfileWire, Snapshot
from pyvelo.manage.steps import binding_field, holding, source_of

_MOST_LISTED: Final = 30
_NOT_APPLIED: Final[Mapping[ResourceKey, Flat]] = {}
_REVIVES: Final = "turning it on would bring back settings pyvelo cannot manage"


class _Family(NamedTuple):
    find: Callable[[str], object]
    names: list[str]


class ProfileRefusal(NamedTuple):
    """A setting of a profile that cannot be written as asked, and why."""

    profile: ResourceKey
    path: FieldPath
    message: str


type _NameKind = Literal["application", "category", "service"]


class _Use(NamedTuple):
    path: FieldPath
    kind: _NameKind
    name: str | None
    within: BaseModel
    """The rule or section it is part of, which is written whole."""


def _families(ctx: Desired) -> Mapping[_NameKind, _Family]:
    services = ctx.cloud_security_services.items()
    return {
        "application": _Family(ctx.application, sorted(ctx.applications)),
        "category": _Family(ctx.category, sorted(ctx.categories)),
        "service": _Family(
            lambda name: automated_service(ctx, name),
            sorted(name for name, row in services if automated(row)),
        ),
    }


def _segment_uses(at: FieldPath, segment: Segment) -> Iterator[_Use]:
    for rule in segment.firewall:
        path = (*at, "firewall", rule.name, "match", "application")
        yield _Use(path, "application", rule.match.application, rule)
    for policy in segment.business_policy:
        match = (*at, "business_policy", policy.name, "match")
        name = policy.match.application
        yield _Use((*match, "application"), "application", name, policy)
        yield _Use((*match, "category"), "category", policy.match.category, policy)
    if (security := segment.cloud_security) is not None:
        path = (*at, "cloud_security", "service")
        yield _Use(path, "service", security.service, security)


def _uses(profile: Profile) -> dict[FieldPath, _Use]:
    return {
        use.path: use
        for name, segment in profile.segments.items()
        for use in _segment_uses(("segments", name), segment)
    }


def _choices(name: str, names: list[str]) -> str:
    if len(names) <= _MOST_LISTED:
        return f"; there is: {names_of(names)}"
    by_lower = {known.lower(): known for known in names}
    close = [by_lower[found] for found in get_close_matches(name.lower(), by_lower)]
    return f"; close to it: {names_of(close)}" if close else ""


def _dormant(profile: Profile, wire: ProfileWire) -> Iterator[tuple[FieldPath, str]]:
    """Each setting *profile* turns on over dormant settings it cannot state."""
    for name, entry in device_segments(wire).items():
        if (segment := profile.segments.get(name)) is None:
            continue
        for field, wanted, problem in (
            ("vpn", segment.vpn, dormant_vpn_problem(entry)),
            ("cloud_security", segment.cloud_security, dormant_css_problem(entry)),
        ):
            if wanted is not None and problem is not None:
                yield ("segments", name, field), f"{_REVIVES}: {problem.reason}"


def _switched(profile: Profile, wire: ProfileWire) -> Iterator[tuple[FieldPath, str]]:
    """Each cloud security service that *profile* puts in the place of a stored one."""
    for name, entry in device_segments(wire).items():
        segment = profile.segments.get(name)
        if segment is None or segment.cloud_security is None:
            continue
        block, chosen = as_object(entry.get("css")), segment.cloud_security.service
        stored = as_object(block.get("provider")).get("logicalId")
        for row in segment_refs(wire, PROVIDER_REF, name):
            if row.get("logicalId") == stored and (was := row.get("name")) != chosen:
                first = "" if block.get("enabled") is True else f"choose {was}, apply, "
                told = (
                    f"the VCO does not change {was} to another service in one step;"
                    f" {first}turn cloud security off, apply, then choose {chosen}"
                )
                yield ("segments", name, "cloud_security", "service"), told


def _unknown(
    profile: Profile, before: Profile | None, families: Mapping[_NameKind, _Family]
) -> Iterator[tuple[FieldPath, str]]:
    """Each name of nothing in what of *profile* differs from *before*."""
    had = {} if before is None else _uses(before)
    for path, use in _uses(profile).items():
        was = had.get(path)
        if use.name is None or (was is not None and was.within == use.within):
            continue
        find, names = families[use.kind]
        try:
            _ = find(use.name)
        except PutError as error:
            yield path, f"{error}{_choices(use.name, names)}"


type Fields = AbstractSet[tuple[ResourceKey, FieldPath]]


def fields_applied(plan: Plan) -> Fields:
    """The fields that *plan* changes in the VCO."""
    return {
        (found.key, binding_field(change.path))
        for found in plan.resources
        for change in found.changes
        if change.outcome is FieldOutcome.APPLY
    }


def dropped_hubs(
    profile: Profile, before: Profile, edges: Mapping[str, Edge]
) -> Iterator[tuple[str, str]]:
    """Each hub, after its segment, that *profile* no longer lists by any name."""
    for name, segment in profile.segments.items():
        old = before.segments.get(name)
        hubs = () if segment.vpn is None else segment.vpn.hubs
        kept = {*hubs, *(edges[hub].renamed_from for hub in hubs if hub in edges)}
        if old is not None and old.vpn is not None:
            yield from ((name, hub) for hub in old.vpn.hubs if hub not in kept)


def _unwritten_rule(
    segment: str, listing: Literal["hubs", "backhaul"], rule: str, hub: str, reason: str
) -> tuple[FieldPath, str]:
    return (
        ("segments", segment, "vpn", listing),
        f"the business policy {rule} {hub} and cannot be changed: {reason}",
    )


def _stranded(
    dropped: Iterable[tuple[str, str]], uses: Read[tuple[HubUse, ...]], reason: str
) -> Iterator[tuple[FieldPath, str]]:
    """Each dropped hub that rules which cannot be written, for *reason*, may use."""
    for segment, hub in dropped:
        rules = (
            ["may still use"]
            if isinstance(uses, Unrepresentable)
            else [
                f'rule "{use.rule}" still uses'
                for use in uses
                if (use.segment, use.hub) == (segment, hub)
            ]
        )
        for rule in rules:
            yield _unwritten_rule(segment, "hubs", rule, hub, reason)


def _loses_backhaul(before: Segment | None, after: Segment | None, hub: str) -> bool:
    """Whether *hub* stays listed and leaves the backhaul list."""
    if before is None or before.vpn is None or after is None or after.vpn is None:
        return False
    old, new = before.vpn, after.vpn
    return hub in old.backhaul and hub in new.hubs and hub not in new.backhaul


def _stopped_moves(
    profile: Profile,
    before: Profile,
    uses: Read[tuple[HubUse, ...]],
    applied: Collection[FieldPath],
    reason: str,
) -> Iterator[tuple[FieldPath, str]]:
    """Each hub that only loses backhaul and that a rule should move off, but cannot.

    A rule may stay on such a hub, so one the files never held, or rules whose hubs
    cannot be read at all, are no problem. *applied* holds the last applied fields.
    """
    if isinstance(uses, Unrepresentable):
        return
    wanted = {
        (path[1], path[3]): action.backhaul_hubs
        for path, action in _actions(profile).items()
    }
    for segment, rule, hub in uses:
        old, new = before.segments.get(segment), profile.segments.get(segment)
        if not _loses_backhaul(old, new, hub):
            continue
        deleted = ("segments", segment, "business_policy", rule) in applied
        if hub not in wanted.get((segment, rule), () if deleted else (hub,)):
            still = f'rule "{rule}" still uses'
            yield _unwritten_rule(segment, "backhaul", still, hub, reason)


def _actions(profile: Profile | None) -> dict[FieldPath, DefaultRuleAction]:
    return {
        path: action
        for name, segment in (profile.segments if profile else {}).items()
        for path, action in rule_actions(
            ("segments", name), segment.business_policy, segment.default_rules
        )
    }


def _stored_ports(wire: ProfileWire) -> set[str]:
    models = as_object(module_data(wire, "deviceSettings").get("models")).values()
    return {
        name
        for model in map(as_object, models)
        for port in (
            *rows_at(model, "routedInterfaces"),
            *rows_at(model, "lan", "interfaces"),
        )
        if isinstance(name := port.get("name"), str)
    }


def _not_stored(
    profile: Profile,
    before: Profile | None,
    wire: ProfileWire,
    held: Collection[FieldPath],
    edge_names: Mapping[str, str],
) -> Iterator[tuple[FieldPath, str]]:
    """Each hub or port that a changed rule names and *wire* does not have.

    Only those of a VPN or ports that cannot be read; the model checks the rest.
    """
    logical_ids = {name: number for number, name in edge_names.items()}
    unread_ports = any(path[0] == "models" for path in held if path)
    had = _actions(before)
    for path, action in _actions(profile).items():
        if action == had.get(path):
            continue
        segment, port = path[1], action.steering.port
        if ("segments", segment, "vpn") in held:
            for hub in action.backhaul_hubs:
                if not hub_services(wire, segment, logical_ids.get(hub, "")):
                    yield (
                        (*path, "backhaul_hubs"),
                        f"{hub} is not a VPN hub of the segment",
                    )
        if unread_ports and port is not None and port not in _stored_ports(wire):
            yield (*path, "steering", "port"), f"{port} is not a port of the profile"


def _held(path: FieldPath, held: Mapping[FieldPath, str]) -> bool:
    """Whether the module that the setting at *path* is saved in is not written."""
    source = source_of("Profile", binding_field(path))
    return holding("Profile", held, source) is not None


def profile_refusals(
    documents: Documents,
    observed: Seen,
    snapshot: Snapshot,
    *,
    applied: Fields | None = None,
    previous: Mapping[ResourceKey, Flat] = _NOT_APPLIED,
) -> Iterator[ProfileRefusal]:
    """What the changed profiles of *documents* ask for that cannot be written.

    *applied* limits it to those fields; None takes each that differs from the VCO.
    *previous* holds what was last applied to each.
    """
    families = _families(Desired.of(snapshot, "", comment_stamp=None))
    for profile in documents.profiles.values():
        key = ResourceKey("Profile", profile.name)
        seen = observed.get(key)
        held = {} if seen is None else seen.held
        before = seen.value if seen and isinstance(seen.value, Profile) else None
        found = [*_unknown(profile, before, families)]
        if (wire := snapshot.profiles.get(profile.name)) is not None:
            found += _dormant(profile, wire)
            found += _switched(profile, wire)
            found += _not_stored(profile, before, wire, held, snapshot.edge_names)
            if before is not None and (unread := holding("Profile", held, "QOS")):
                dropped = dropped_hubs(profile, before, documents.edges)
                uses = hub_uses(wire, snapshot.edge_names)
                found += _stranded(dropped, uses, held[unread])
                found += _stopped_moves(
                    profile,
                    before,
                    uses,
                    previous[key].leaves if key in previous else (),
                    held[unread],
                )
        for path, message in found:
            unsent = applied is not None and (key, binding_field(path)) not in applied
            if not unsent and not _held(path, held):
                yield ProfileRefusal(key, path, message)
