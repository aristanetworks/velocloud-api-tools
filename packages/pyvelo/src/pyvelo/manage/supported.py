"""What v1 cannot write yet, refused as "is not supported yet" before any call.

A refusal here is lifted by deleting its rule once the engine can write the value.
unsupported decides from the documents alone; unsupported_changes needs the observed
resource.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Final

from pyvelo.manage.flatten import FieldPath, name_order, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile, Resource, ResourceKey
from pyvelo.manage.model.edge import stays_on
from pyvelo.manage.model.edge_overrides import (
    OWN_PORTS,
    PORT_OVERRIDES,
    UNITS_TAKEN_OVER,
    VLAN_MAPS,
    VLAN_OVERRIDES,
    PortOverride,
)
from pyvelo.manage.model.edge_vlans import LocalVlan
from pyvelo.manage.model.profile import Access, Disabled, Interface, Routed, Trunk
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    PerEdge,
    Shared,
    local_vlan_label,
    names_by_id,
    numbered_vlan,
    prefix_length,
    vlan_label,
)
from pyvelo.manage.problems import Problem

SUPPORTED_VLAN_PREFIXES: Final = range(16, 31)
SHARED_VLAN_OVERRIDE: Final = "overriding a shared VLAN is not supported yet"
PORT_KINDS_CHANGEABLE: Final = frozenset({"edge6X0"})
_UNIT_FIELDS: Final = tuple(dict.fromkeys(at[:1] for at in UNITS_TAKEN_OVER))


def unsupported(documents: Documents) -> Iterator[Problem]:
    """What *documents* state that v1 cannot write yet."""
    for name, profile in documents.profiles.items():
        file = documents.files.get(ResourceKey("Profile", name))
        for vlan_id, vlan in profile.vlans.items():
            addressing = vlan.addressing
            length = prefix_length(addressing)
            field = "prefix_length" if isinstance(addressing, PerEdge) else "address"
            if length not in SUPPORTED_VLAN_PREFIXES:
                yield Problem(
                    file,
                    render_path((*VLANS_FIELD, str(vlan_id), "addressing", field)),
                    f"{vlan_label(vlan_id, vlan.name)}: a /{length} prefix is not"
                    " supported yet",
                )
    for name, edge in documents.edges.items():
        yield from _override_problems(documents, name, edge)
        yield from _edge_prefix_problems(documents, name, edge)


def _edge_prefix_problems(
    documents: Documents, name: str, edge: Edge
) -> Iterator[Problem]:
    file = documents.files.get(ResourceKey("Edge", name))
    profile = documents.profiles.get(edge.profile)
    names = {} if profile is None else names_by_id(profile.vlans)
    for path, vlans in edge.vlan_maps:
        for vlan_id, vlan in vlans.items():
            length = vlan.address.network.prefixlen
            label = (
                local_vlan_label(vlan_id, vlan.name)
                if isinstance(vlan, LocalVlan)
                else vlan_label(vlan_id, names.get(vlan_id))
            )
            if length not in SUPPORTED_VLAN_PREFIXES:
                yield Problem(
                    file,
                    render_path((*path, str(vlan_id), "address")),
                    f"{label}: a /{length} prefix is not supported yet",
                )


def _override_problems(
    documents: Documents, name: str, edge: Edge
) -> Iterator[Problem]:
    file = documents.files.get(ResourceKey("Edge", name))
    profile = documents.profiles.get(edge.profile)
    if profile is None:
        return
    for vlan_id in edge.vlan_overrides:
        vlan = profile.vlans.get(vlan_id)
        if vlan is not None and isinstance(vlan.addressing, Shared):
            yield Problem(
                file,
                render_path((*VLAN_OVERRIDES, str(vlan_id))),
                f"{vlan_label(vlan_id, vlan.name)} is shared on profile"
                f" {profile.name};"
                f" {SHARED_VLAN_OVERRIDE}",
            )
    if (section := profile.models.get(edge.model)) is None:
        return
    for port, override in edge.port_overrides.items():
        inherited = section.interfaces.get(port)
        if inherited is not None and _capability_changed(inherited, override):
            yield Problem(
                file,
                render_path((*PORT_OVERRIDES, port)),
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
    if isinstance(was, Routed) and isinstance(now, Routed) and was.mode != now.mode:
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


type _Unit = str | int
"""A port by its name, or a VLAN by its ID."""


def _taken_over(edge: Edge) -> set[_Unit]:
    """The ports and the profile VLANs that *edge* takes over."""
    ports: set[_Unit] = {port for _, taken in edge.port_maps for port in taken}
    return ports | {*edge.vlan_overrides}


def _held_units(held: Collection[FieldPath]) -> set[_Unit]:
    return {
        int(path[-1]) if path[:-1] in VLAN_MAPS else path[-1]
        for path in held
        if path[:-1] in UNITS_TAKEN_OVER
    }


def _listed(units: Iterable[_Unit], vlan_names: Mapping[int, str]) -> str:
    """*units* as a message lists them, each VLAN with its name in *vlan_names*."""
    return ", ".join(
        vlan_label(unit, vlan_names.get(unit)) if isinstance(unit, int) else unit
        for unit in sorted(units, key=lambda unit: name_order(str(unit)))
    )


def _edge_changes(
    desired: Edge, observed: Edge, held: Collection[FieldPath]
) -> Iterator[Problem]:
    for port, was in observed.interfaces.items():
        now = desired.interfaces.get(port)
        if was.address is not None and now is not None and now.address is None:
            yield Problem(
                None,
                render_path((*OWN_PORTS, port, "address")),
                f"{port}: removing an edge interface address is not supported yet",
            )
    if stays_on(desired.profile, observed, held):
        return
    stated_units = (
        (
            "while overriding",
            _listed(_taken_over(desired), {}),
            "no overrides or lags",
        ),
        (
            "with local VLANs",
            ", ".join(
                numbered_vlan(vlan_id, name)
                for vlan_id, name in names_by_id(desired.local_vlans).items()
            ),
            "none",
        ),
    )
    for held_as, listed, remedy in stated_units:
        if listed:
            yield Problem(
                None,
                "profile",
                f"moving to profile {desired.profile} {held_as} {listed}"
                f" is not supported yet; move the edge in a run that states {remedy}",
            )
    overridden = _taken_over(observed) | {*observed.local_vlans}
    stated = _taken_over(desired) | {*desired.local_vlans}
    if unread := [render_path(p) for p in _UNIT_FIELDS if p in held]:
        yield Problem(
            None,
            "profile",
            f"moving to profile {desired.profile} while {' and '.join(unread)}"
            " cannot be read is not supported yet",
        )
    if dropped := (overridden | _held_units(held)) - stated:
        yield Problem(
            None,
            "profile",
            f"moving to profile {desired.profile} while turning off the overrides"
            f" of {_listed(dropped, names_by_id(observed.local_vlans))} is not"
            " supported yet; turn them off in a run before the move",
        )


def unsupported_changes(
    desired: Resource, observed: Resource | None, *, held: Collection[FieldPath]
) -> Iterator[Problem]:
    """The changes from *observed*, with *held* unread, that v1 cannot write yet."""
    if isinstance(desired, Profile) and isinstance(observed, Profile):
        yield from _profile_changes(desired, observed)
    elif isinstance(desired, Edge) and isinstance(observed, Edge):
        yield from _edge_changes(desired, observed, held)
