"""What a profile change asks for that its write could not do, found before any call.

Unknown name: an application, category or cloud security service there is none of.
Dormant settings: what the VCO keeps for a VPN or cloud security that is off; turning
    it on brings them back, so those the model cannot state would come on unseen.
"""

from collections.abc import Callable, Iterator, Mapping
from collections.abc import Set as AbstractSet
from difflib import get_close_matches
from typing import Final, Literal, NamedTuple

from pydantic import BaseModel

from pyvelo.core.json import is_dict
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.cloud_security_get import automated, dormant_css_problem
from pyvelo.manage.bindings.cloud_security_put import automated_service
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import per_segment
from pyvelo.manage.bindings.vpn_get import dormant_vpn_problem
from pyvelo.manage.compare import FieldOutcome
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.model.common import names_of
from pyvelo.manage.model.profile import Segment
from pyvelo.manage.plan import Plan
from pyvelo.manage.read import Seen
from pyvelo.manage.snapshot import ProfileWire, Snapshot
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
    entries = per_segment(wire, "deviceSettings", lambda _, entry: entry)
    if isinstance(entries, Unrepresentable):
        return
    for name, segment in profile.segments.items():
        entry = entries.get(name)
        if not is_dict(entry):
            continue
        for field, wanted, problem in (
            ("vpn", segment.vpn, dormant_vpn_problem(entry)),
            ("cloud_security", segment.cloud_security, dormant_css_problem(entry)),
        ):
            if wanted is not None and problem is not None:
                yield ("segments", name, field), f"{_REVIVES}: {problem.reason}"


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
) -> Iterator[ProfileRefusal]:
    """What the changed profiles of *documents* ask for that cannot be written.

    *applied* limits it to those fields; None takes each that differs from the VCO.
    """
    families = _families(Desired.of(snapshot, "", comment_stamp=None))
    for profile in documents.profiles.values():
        key = ResourceKey("Profile", profile.name)
        seen = observed.get(key)
        before = seen.value if seen and isinstance(seen.value, Profile) else None
        found = [*_unknown(profile, before, families)]
        if (wire := snapshot.profiles.get(profile.name)) is not None:
            found += _dormant(profile, wire)
        held = {} if seen is None else seen.held
        for path, message in found:
            unsent = applied is not None and (key, binding_field(path)) not in applied
            if not unsent and not _held(path, held):
                yield ProfileRefusal(key, path, message)
