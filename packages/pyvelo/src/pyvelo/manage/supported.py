"""What v1 cannot write yet, refused as "is not supported yet" before any call.

A refusal here is lifted by deleting its rule once the engine can write the value.
unsupported decides from the documents alone; unsupported_changes needs the observed
resource.
"""

from collections.abc import Collection, Iterator
from typing import Final

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey
from pyvelo.manage.model.edge_overrides import PortOverride
from pyvelo.manage.model.high_availability import ActiveStandby
from pyvelo.manage.model.profile import Access, Disabled, Interface, Routed, Trunk
from pyvelo.manage.model.vlan import PerEdge, Shared, prefix_length
from pyvelo.manage.problems import Problem

SUPPORTED_VLAN_PREFIXES: Final = range(16, 31)
SHARED_VLAN_OVERRIDE: Final = "overriding a shared VLAN is not supported yet"
PORT_KINDS_CHANGEABLE: Final = frozenset({"edge6X0"})
_HIGH_AVAILABILITY: Final = Problem(
    None, "high_availability", "changing high availability is not supported yet"
)
_UNIT_FIELDS: Final[tuple[FieldPath, ...]] = (("overrides",), ("local_vlans",))


def unsupported(documents: Documents) -> Iterator[Problem]:
    """What *documents* state that v1 cannot write yet."""
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for vlan_name, vlan in profile.vlans.items():
            addressing = vlan.addressing
            length = prefix_length(addressing)
            field = "prefix_length" if isinstance(addressing, PerEdge) else "address"
            if length not in SUPPORTED_VLAN_PREFIXES:
                yield Problem(
                    file,
                    render_path(("vlans", vlan_name, "addressing", field)),
                    f"VLAN {vlan_name}: a /{length} prefix is not supported yet",
                )
    for name, edge in documents.edges.items():
        yield from _override_problems(documents, name, edge)
        yield from _edge_prefix_problems(documents, name, edge)


def _edge_prefix_problems(
    documents: Documents, name: str, edge: Edge
) -> Iterator[Problem]:
    file = documents.files.get(ResourceKey("Edge", name))
    for path, vlans in edge.vlan_maps:
        for vlan_name, vlan in vlans.items():
            length = vlan.address.network.prefixlen
            if length not in SUPPORTED_VLAN_PREFIXES:
                yield Problem(
                    file,
                    render_path((*path, vlan_name, "address")),
                    f"VLAN {vlan_name}: a /{length} prefix is not supported yet",
                )


def _override_problems(
    documents: Documents, name: str, edge: Edge
) -> Iterator[Problem]:
    file = documents.files.get(ResourceKey("Edge", name))
    profile = documents.profiles.get(edge.profile)
    if profile is None:
        return
    for vlan_name in edge.vlan_overrides:
        vlan = profile.vlans.get(vlan_name)
        if vlan is not None and isinstance(vlan.addressing, Shared):
            yield Problem(
                file,
                render_path(("overrides", "vlans", vlan_name)),
                f"VLAN {vlan_name} is shared on profile {profile.name};"
                f" {SHARED_VLAN_OVERRIDE}",
            )
    if (section := profile.models.get(edge.model)) is None:
        return
    for port, override in edge.port_overrides.items():
        inherited = section.interfaces.get(port)
        if inherited is not None and _capability_changed(inherited, override):
            yield Problem(
                file,
                render_path(("overrides", "interfaces", port)),
                f"{port} is {inherited.mode} on profile {profile.name}; overriding"
                f" it as {override.mode} is not supported yet",
            )


def _kind(port: Interface) -> str | None:
    if isinstance(port, Access | Trunk):
        return "switched"
    return "routed" if isinstance(port, Routed) else None


def _capability_changed(inherited: Interface, override: PortOverride) -> bool:
    """Whether *override* makes a routed port switched or the reverse.

    A disabled profile port may be stored either way, so only an override as
    routed is refused here; the snapshot's profile row decides the rest.
    """
    routed = isinstance(override, Routed)
    if isinstance(inherited, Disabled):
        return routed
    return routed != isinstance(inherited, Routed)


def _change(was: Interface | None, now: Interface) -> str | None:
    before, after = (None if was is None else _kind(was)), _kind(now)
    if before and after and before != after:
        return "a port between switched and routed"
    if isinstance(was, Routed) and isinstance(now, Routed) and was.role != now.role:
        return "a routed port between LAN and WAN"
    return None


def _profile_changes(desired: Profile, observed: Profile) -> Iterator[Problem]:
    for family, section in desired.models.items():
        before = observed.models.get(family)
        if before is None:
            yield Problem(
                None,
                render_path(("models", family)),
                f"adding device family {family} is not supported yet",
            )
        elif family not in PORT_KINDS_CHANGEABLE:
            for port, mode in section.interfaces.items():
                if change := _change(before.interfaces.get(port), mode):
                    yield Problem(
                        None,
                        render_path(("models", family, "interfaces", port)),
                        f"{family} {port}: changing {change} is not supported yet",
                    )


def _taken_over(edge: Edge) -> set[str]:
    return {*edge.port_overrides, *edge.vlan_overrides}


def _held_units(held: Collection[FieldPath]) -> set[str]:
    found: set[str] = set()
    for path in held:
        match path:
            case ("overrides", "interfaces" | "vlans", name) | ("local_vlans", name):
                found.add(name)
            case _:
                pass
    return found


def _edge_changes(
    desired: Edge, observed: Edge, held: Collection[FieldPath]
) -> Iterator[Problem]:
    for port, was in observed.interfaces.items():
        now = desired.interfaces.get(port)
        if was.address is not None and now is not None and now.address is None:
            yield Problem(
                None,
                render_path(("interfaces", port, "address")),
                f"{port}: removing an edge interface address is not supported yet",
            )
    stated = desired.high_availability
    if stated is not None and stated != observed.high_availability:
        yield _HIGH_AVAILABILITY
    if desired.profile == observed.profile:
        return
    stated_units = (
        ("while overriding", sorted(_taken_over(desired)), "no overrides"),
        ("with local VLANs", list(desired.local_vlans), "none"),
    )
    for held_as, names, remedy in stated_units:
        if names:
            yield Problem(
                None,
                "profile",
                f"moving to profile {desired.profile} {held_as} {', '.join(names)}"
                f" is not supported yet; move the edge in a run that states {remedy}",
            )
    overridden = _taken_over(observed) | observed.local_vlans.keys()
    kept = _taken_over(desired) | desired.local_vlans.keys()
    if unread := [render_path(p) for p in _UNIT_FIELDS if p in held]:
        yield Problem(
            None,
            "profile",
            f"moving to profile {desired.profile} while {' and '.join(unread)}"
            " cannot be read is not supported yet",
        )
    if dropped := sorted((overridden | _held_units(held)) - kept):
        yield Problem(
            None,
            "profile",
            f"moving to profile {desired.profile} while turning off the overrides"
            f" of {', '.join(dropped)} is not supported yet; turn them off in a run"
            " before the move",
        )


def unsupported_changes(
    desired: Resource, observed: Resource | None, *, held: Collection[FieldPath]
) -> Iterator[Problem]:
    """The changes from *observed*, with *held* unread, that v1 cannot write yet."""
    if isinstance(desired, Profile) and isinstance(observed, Profile):
        yield from _profile_changes(desired, observed)
    elif isinstance(desired, Edge) and isinstance(observed, Edge):
        yield from _edge_changes(desired, observed, held)
    elif isinstance(desired, Edge) and isinstance(
        desired.high_availability, ActiveStandby
    ):
        yield _HIGH_AVAILABILITY
