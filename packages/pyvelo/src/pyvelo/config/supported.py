"""What v1 cannot write yet, refused as "is not supported yet" before any call.

A refusal here is lifted by deleting its rule once the engine can write the value.
unsupported decides from the documents alone; unsupported_changes needs the observed
resource.
"""

from collections.abc import Collection, Iterator
from typing import Final

from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.load import Documents
from pyvelo.config.model import Edge, Profile, Resource, ResourceKey
from pyvelo.config.model.profile import Access, Interface, Routed, Trunk
from pyvelo.config.model.vlan import PerEdge, prefix_length
from pyvelo.config.problems import Problem

SUPPORTED_VLAN_PREFIXES: Final = range(16, 31)
PORT_KINDS_CHANGEABLE: Final = frozenset({"edge6X0"})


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


def _override_problems(
    documents: Documents, name: str, edge: Edge
) -> Iterator[Problem]:
    file = documents.files.get(ResourceKey("Edge", name))
    profile = documents.profiles.get(edge.profile)
    section = None if profile is None else profile.models.get(edge.model)
    if profile is None or section is None:
        return
    for port in edge.port_overrides:
        inherited = section.interfaces.get(port)
        if inherited is not None and not isinstance(inherited, Routed):
            yield Problem(
                file,
                render_path(("overrides", "interfaces", port)),
                f"{port} is {inherited.mode} on profile {profile.name}; overriding"
                " it as routed is not supported yet",
            )


def _kind(port: Interface) -> str | None:
    if isinstance(port, Access | Trunk):
        return "switched"
    return "routed" if isinstance(port, Routed) else None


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


def _held_overrides(held: Collection[FieldPath]) -> set[str]:
    ports: set[str] = set()
    for path in held:
        match path:
            case ("overrides", "interfaces", port):
                ports.add(port)
            case _:
                pass
    return ports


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
    if desired.profile == observed.profile:
        return
    if desired.port_overrides:
        yield Problem(
            None,
            "profile",
            f"moving to profile {desired.profile} while overriding"
            f" {', '.join(desired.port_overrides)} is not supported yet;"
            " move the edge in a run that states no overrides",
        )
    overridden = observed.port_overrides.keys() | _held_overrides(held)
    if dropped := sorted(overridden - desired.port_overrides.keys()):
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
