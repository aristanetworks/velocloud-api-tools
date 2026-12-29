"""Changes of an edge's ports while its WAN links use them.

The VCO stores a link on a port that is no routed wan port, and the edge's links then
cannot be read.
"""

from collections.abc import Iterator, Mapping
from typing import Final, NamedTuple

from pyvelo.manage.bindings.helpers import as_object
from pyvelo.manage.bindings.wan_links_get import link_ports, wan_link_rows
from pyvelo.manage.checks.after_run import ports_overridden
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import FieldPath, Leaves, entry_of, render_path, starts_with
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import Family
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import observed_flat
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire

_LINKS: Final[FieldPath] = ("wan_links",)


def _wan_roles(edge: Leaves, profile: Leaves, family: Family) -> dict[str, bool]:
    """Whether each port of *edge* is a routed wan port; none whose role is not read."""
    inherited = {
        port: as_object(mode).get("mode") == "wan"
        for path in edge
        if (port := entry_of(path, ("interfaces",))) is not None
        and (mode := profile.get(("models", family, "interfaces", port))) is not None
    }
    own = {
        port: edge.get(("overrides", "interfaces", port, "mode")) == "wan"
        for port in ports_overridden(edge)
    }
    return inherited | own


class _Ports(NamedTuple):
    """An edge's settings and its ports' roles, before or after the run."""

    leaves: Leaves
    is_wan: Mapping[str, bool]


def _before_and_after(
    run: ProposedRun, key: ResourceKey, family: Family
) -> tuple[_Ports, _Ports]:
    before = observed_flat(run.seen.get(key)).leaves
    after = run.after.settings(key).leaves
    was, now = (
        run.after.profile(str(leaves.get(("profile",)))) for leaves in (before, after)
    )
    return (
        _Ports(before, _wan_roles(before, was.before, family)),
        _Ports(after, _wan_roles(after, now.after, family)),
    )


def _in_use(
    edge: EdgeWire, before: _Ports, after: _Ports
) -> Iterator[tuple[FieldPath, str]]:
    """Each port with a link in the VCO that the run leaves no routed wan port."""
    linked = link_ports(wan_link_rows(edge), "USER_DEFINED")
    own = ports_overridden(after.leaves)
    for port, was_wan in before.is_wan.items():
        if was_wan and after.is_wan.get(port) is False and port in linked:
            at = ("overrides", "interfaces") if port in own else ("interfaces",)
            yield (
                (*at, port),
                (
                    f"{port} would be no routed wan port, and the edge's"
                    f" {MODULE_NAMES['WAN']} in the VCO still use {port}; remove that"
                    " use first, then make this change in a run of its own"
                ),
            )


def _links_on_no_wan_port(
    run: ProposedRun, key: ResourceKey, edge: EdgeWire, after: _Ports
) -> Iterator[tuple[FieldPath, str]]:
    """Each link the run puts on a port that what it keeps of the VCO makes unfit."""
    if not any(starts_with(c.path, _LINKS) for c in run.after.changes(key)):
        return
    linked = link_ports(wan_link_rows(edge), "USER_DEFINED")
    for path in after.leaves:
        match path:
            case ("wan_links", _, "interfaces", port) if port not in linked:
                if after.is_wan.get(port) is False:
                    yield (
                        path[:-1],
                        (
                            f"{port} would be no routed wan port on the edge after this"
                            " run, which keeps what was changed in the VCO; roll that"
                            " back, or make the files state it, then add the link"
                        ),
                    )
            case _:
                pass


def port_use_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each change of an edge's ports or links that would stop half-way."""
    for name, file in run.documents.edges.items():
        if (edge := run.snapshot.edges.get(name)) is None:
            continue
        key = ResourceKey("Edge", name)
        before, after = _before_and_after(run, key, file.model)
        for path, message in (
            *_in_use(edge, before, after),
            *_links_on_no_wan_port(run, key, edge, after),
        ):
            yield Problem(run.documents.files.get(key), render_path(path), message)
