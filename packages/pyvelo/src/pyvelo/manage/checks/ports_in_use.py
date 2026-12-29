"""Changes of an edge's ports while its WAN links or other settings use them.

port in use = one that a WAN link or another setting of the edge names. The VCO
    refuses some of these changes, and the others leave links that cannot be read.
"""

from collections.abc import Iterator, Mapping
from typing import Final, NamedTuple

from pyvelo.core.json import json_strings
from pyvelo.manage.bindings.helpers import as_object, module_data
from pyvelo.manage.bindings.interfaces_put import ROUTED, SWITCHED
from pyvelo.manage.bindings.lag_rows import stored_members
from pyvelo.manage.bindings.wan_links_get import (
    carries_no_link,
    link_ports,
    wan_link_rows,
)
from pyvelo.manage.checks.after_run import members_in, ports_overridden
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.flatten import FieldPath, Leaves, entry_of, render_path, starts_with
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import Family
from pyvelo.manage.model.edge_overrides import LAGS, PORT_OVERRIDES, members_at
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in, observed_flat
from pyvelo.manage.snapshot import MODULE_NAMES, EdgeWire

_PORT_LISTS: Final = frozenset({ROUTED[0], SWITCHED[0]})
_PAIR: Final = "ha"
"""Names a port even while there is no pair; a check of its own covers it."""
_LINKS: Final[FieldPath] = ("wan_links",)
_PORT_PATHS: Final[tuple[FieldPath, ...]] = (LAGS, PORT_OVERRIDES, ("interfaces",))


class _Loss(NamedTuple):
    """A port that the run leaves unable to carry a link, or anything at all."""

    path: FieldPath
    port: str
    change: str
    """What the run does to the port."""
    carries_nothing: bool
    """Whether no other setting may use the port either."""


def _wan_roles(edge: Leaves, profile: Leaves, family: Family) -> dict[str, bool]:
    """Whether each port of *edge* is a routed wan port; none whose role is not read."""
    joined = {at[1] for at in members_in(edge).values()}
    inherited = {
        port: as_object(mode).get("mode") == "wan"
        for path in edge
        if (port := entry_of(path, ("interfaces",))) is not None
        and (mode := profile.get(("models", family, "interfaces", port))) is not None
    }
    own = {
        port: edge.get((*at, "mode")) == "wan" and (at[:1] != LAGS or port in joined)
        for port, at in ports_overridden(edge).items()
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


def _losses(before: _Ports, after: _Ports) -> Iterator[_Loss]:
    """Each port that joins a LAG, LAG that loses its members, and lost wan port."""
    was, now = members_in(before.leaves), members_in(after.leaves)
    had, has = ({at[1] for at in found.values()} for found in (was, now))
    joining = {port: at for port, at in now.items() if port not in was}
    emptied = sorted(had - has)
    for port, at in joining.items():
        yield _Loss(at, port, f"{port} joins {at[1]}", carries_nothing=True)
    for lag in emptied:
        change = f"{lag} would have no members"
        yield _Loss((*LAGS, lag), lag, change, carries_nothing=True)
    own = ports_overridden(after.leaves)
    for port, was_wan in before.is_wan.items():
        lost = was_wan and after.is_wan.get(port) is False
        if lost and port not in joining and port not in emptied:
            at = own.get(port, ("interfaces", port))
            change = f"{port} would be no routed wan port"
            yield _Loss(at, port, change, carries_nothing=False)


def _user(edge: EdgeWire, loss: _Loss) -> str | None:
    """What of *edge* as stored uses the port of *loss*, besides its own settings."""
    if loss.port in link_ports(wan_link_rows(edge), "USER_DEFINED"):
        return MODULE_NAMES["WAN"]
    data = module_data(edge, "deviceSettings")
    others = {k: v for k, v in data.items() if k not in {*_PORT_LISTS, _PAIR}}
    used = loss.carries_nothing and loss.port in json_strings(others)
    return MODULE_NAMES["deviceSettings"] if used else None


def _in_use(
    edge: EdgeWire, before: _Ports, after: _Ports
) -> Iterator[tuple[FieldPath, str]]:
    for loss in _losses(before, after):
        if (user := _user(edge, loss)) is not None:
            yield (
                loss.path,
                (
                    f"{loss.change}, and the edge's {user} in the VCO still use"
                    f" {loss.port}; remove that use first, then make this change in a"
                    " run of its own"
                ),
            )


def _links_on_no_wan_port(
    run: ProposedRun, key: ResourceKey, edge: EdgeWire, after: _Ports
) -> Iterator[tuple[FieldPath, str]]:
    """Each link the run puts on a port that what it keeps of the VCO makes unfit."""
    if not any(starts_with(c.path, _LINKS) for c in run.after.changes(key)):
        return
    linked = link_ports(wan_link_rows(edge), "USER_DEFINED")
    held = held_in(run.seen, key)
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
                elif port not in after.is_wan and (
                    (*LAGS, port) in held or carries_no_link(edge, port)
                ):
                    reason = next(
                        (
                            held[(*at, port)]
                            for at in _PORT_PATHS
                            if (*at, port) in held
                        ),
                        "it is no routed wan port there",
                    )
                    yield (
                        path[:-1],
                        (
                            f"{port} cannot be read: {reason}; change that in the VCO"
                            " before adding a link on it"
                        ),
                    )
            case _:
                pass


def _half_read(
    run: ProposedRun, key: ResourceKey, edge: EdgeWire
) -> Iterator[tuple[FieldPath, str]]:
    """Each port the run would move into or out of a LAG when one is not read."""
    held = held_in(run.seen, key)
    changed = [change.path for change in run.after.changes(key)]
    moved = {entry_of(path, ("interfaces",)) for path in changed}
    moved |= ports_overridden(changed).keys()
    stated = run.documents.edges[key.name].lag_of
    for port, lag in sorted({*stored_members(edge).items(), *stated.items()}):
        reason = held.get((*LAGS, lag)) or held.get((*PORT_OVERRIDES, port))
        if port in moved and reason is not None:
            yield (
                (*members_at(lag), port),
                (
                    f"{port} cannot join or leave {lag} while one of them cannot be"
                    f" read: {reason}; change that in the VCO first"
                ),
            )


def port_use_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each change of an edge's ports or links that would stop half-way."""
    for name, file in run.documents.edges.items():
        if (edge := run.snapshot.edges.get(name)) is None:
            continue
        key = ResourceKey("Edge", name)
        before, after = _before_and_after(run, key, file.model)
        for path, message in (
            *_half_read(run, key, edge),
            *_in_use(edge, before, after),
            *_links_on_no_wan_port(run, key, edge, after),
        ):
            yield Problem(run.documents.files.get(key), render_path(path), message)
