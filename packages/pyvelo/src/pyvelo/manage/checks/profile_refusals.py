"""What a profile change asks for that its write could not do, found before any call.

Unknown name: an application, category or cloud security service there is none of.
Dormant settings: what the VCO keeps for a VPN or cloud security that is off; turning
    it on brings them back, so those the model cannot state would come on unseen.
"""

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from difflib import get_close_matches
from typing import Final, Literal, NamedTuple

from pydantic import BaseModel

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
    rows_at,
    segment_refs,
    stored_models,
)
from pyvelo.manage.bindings.vpn_get import dormant_vpn_problem, hub_services
from pyvelo.manage.checks.hubs_in_use import LostHub
from pyvelo.manage.checks.subinterface_refusals import (
    ProfileWrite,
    subinterface_problems,
)
from pyvelo.manage.compare import FieldChange, FieldOutcome
from pyvelo.manage.flatten import FieldPath, Flat, flatten
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.high_availability import HIGH_AVAILABILITY_FIELD
from pyvelo.manage.model.policy import DefaultRuleAction, rule_actions
from pyvelo.manage.model.profile import Segment, Vpn
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Observation, Seen, observed_flat
from pyvelo.manage.snapshot import ProfileWire, Snapshot
from pyvelo.manage.state import with_changes
from pyvelo.manage.steps import binding_field, holding, source_of

_MOST_LISTED: Final = 30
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


def applied_changes(plan: Plan) -> dict[ResourceKey, list[FieldChange]]:
    """What *plan* changes in the VCO, by resource."""
    return {
        found.key: [c for c in found.changes if c.outcome is FieldOutcome.APPLY]
        for found in plan.resources
    }


def profile_write(
    profile: Profile,
    seen: Observation | None,
    wire: ProfileWire | None,
    changes: Iterable[FieldChange] | None,
) -> ProfileWrite:
    """The write of *changes* to *profile*, or of all of it when that is None."""
    before = Flat({}, frozenset()) if seen is None else observed_flat(seen)
    after = flatten(profile) if changes is None else with_changes(before, changes)
    held = {} if seen is None else seen.held
    return ProfileWrite(
        wire,
        before.leaves,
        after.leaves,
        ports_held=holding("Profile", held, "deviceSettings") is not None,
        rules_held=holding("Profile", held, "QOS") is not None,
    )


def profile_writes(
    documents: Documents,
    seen: Seen,
    snapshot: Snapshot,
    changes: Mapping[ResourceKey, Iterable[FieldChange]],
) -> dict[str, ProfileWrite]:
    """The write of each profile of *documents*, by name."""
    return {
        name: profile_write(
            profile, seen.get(key), snapshot.profiles.get(name), changes.get(key, ())
        )
        for name, profile in documents.profiles.items()
        for key in [ResourceKey("Profile", name)]
    }


def is_moved(changes: Iterable[FieldChange]) -> bool:
    """Whether *changes* put an edge on another profile."""
    return any(change.path == ("profile",) for change in changes)


def changes_high_availability(changes: Iterable[FieldChange]) -> bool:
    """Whether *changes* write an edge's high availability."""
    return any(change.path[0] == HIGH_AVAILABILITY_FIELD for change in changes)


def lost_hubs(profile: Profile, before: Profile) -> Iterator[LostHub]:
    """Each hub that a list of *before* holds and that list of *profile* does not."""
    for name, old in before.segments.items():
        if old.vpn is None:
            continue
        segment = profile.segments.get(name)
        now = (segment.vpn if segment else None) or Vpn()
        for hub in old.vpn.hubs:
            if hub not in now.hubs:
                yield LostHub(name, hub, "hubs")
        for hub in old.vpn.backhaul:
            if hub not in now.backhaul:
                yield LostHub(name, hub, "backhaul")


def _actions(profile: Profile | None) -> dict[FieldPath, DefaultRuleAction]:
    return {
        path: action
        for name, segment in (profile.segments if profile else {}).items()
        for path, action in rule_actions(
            ("segments", name), segment.business_policy, segment.default_rules
        )
    }


def _stored_ports(wire: ProfileWire) -> set[str]:
    return {
        name
        for model in stored_models(wire).values()
        for port in (
            *rows_at(model, "routedInterfaces"),
            *rows_at(model, "lan", "interfaces"),
        )
        if isinstance(name := port.get("name"), str)
    }


def _stored_backhaul(wire: ProfileWire, segment: str) -> set[str]:
    """The logical ID of each hub in *segment*'s stored backhaul list."""
    vpn = as_object(device_segments(wire).get(segment, {}).get("vpn"))
    return {str(hub.get("logicalId")) for hub in rows_at(vpn, "backHaulEdges")}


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
                number = logical_ids.get(hub, "")
                if not hub_services(wire, segment, number):
                    kind = "VPN"
                elif number not in _stored_backhaul(wire, segment):
                    kind = "backhaul"
                else:
                    continue
                why = f"{hub} is not a {kind} hub of the segment"
                yield (*path, "backhaul_hubs"), why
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
    plan: Plan | None = None,
) -> Iterator[ProfileRefusal]:
    """What the changed profiles of *documents* ask for that cannot be written.

    *plan* limits it to the fields it changes; None takes each that differs from the
    VCO.
    """
    applied = None if plan is None else applied_changes(plan)
    families = _families(Desired.of(snapshot, "", comment_stamp=None))
    for profile in documents.profiles.values():
        key = ResourceKey("Profile", profile.name)
        seen = observed.get(key)
        held = {} if seen is None else seen.held
        before = seen.value if seen and isinstance(seen.value, Profile) else None
        found = [*_unknown(profile, before, families)]
        wire = snapshot.profiles.get(profile.name)
        if wire is not None or before is None:
            changes = None if applied is None else applied.get(key, [])
            found += subinterface_problems(profile_write(profile, seen, wire, changes))
        if wire is not None:
            found += _dormant(profile, wire)
            found += _switched(profile, wire)
            found += _not_stored(profile, before, wire, held, snapshot.edge_names)
        sent = (
            None
            if applied is None
            else {binding_field(change.path) for change in applied.get(key, [])}
        )
        for path, message in found:
            unsent = sent is not None and binding_field(path) not in sent
            if not unsent and not _held(path, held):
                yield ProfileRefusal(key, path, message)
