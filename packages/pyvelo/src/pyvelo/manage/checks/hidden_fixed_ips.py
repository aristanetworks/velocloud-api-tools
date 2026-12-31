"""Fixed IPs of an edge that no file shows, and what a run would do to them.

The VCO keeps a VLAN's fixed IPs while its DHCP server is off, when a file cannot state
them. Writing the edge with the server on replaces them with those of its file. They go
with their VLAN, and when the edge gives back one that the profile shares. The VCO
refuses the edge while one is outside its VLAN's network.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from typing import Final, NamedTuple

from pydantic import ValidationError

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import ipv4_interface, rows_at
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, row_name, vlan_id_of
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.checks.stated_vlans import (
    EdgeOnProfile,
    StatedVlans,
    edges_on_profiles,
    vlans_leaving,
)
from pyvelo.manage.flatten import FieldPath, Leaves, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_MAPS, VLAN_OVERRIDES
from pyvelo.manage.model.edge_vlans import EdgeVlan, FixedIp
from pyvelo.manage.model.vlan import VLANS_FIELD, dhcp_serves, vlan_label
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.plan import removed_edges, resource_order
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in, observed_flat
from pyvelo.manage.snapshot import vco_id, vco_name
from pyvelo.manage.steps import holding
from pyvelo.manage.yaml import dump_yaml

_REMOVE: Final = "remove them in the VCO first"


class _EdgeVlan(NamedTuple):
    """What decides whether an edge's file can state fixed IPs of a VLAN."""

    at: FieldPath
    """Where the edge's file states its values of the VLAN."""
    serves: bool
    """Whether the VLAN's DHCP server is on."""
    is_shared: bool


def _edge_vlan(edge: Leaves, profile: StatedVlans, vlan_id: int) -> _EdgeVlan | None:
    """The VLAN as *edge* has it, from its own settings or else its *profile*'s."""
    for within in (VLAN_OVERRIDES, LOCAL_VLANS):
        at = (*within, str(vlan_id))
        if (dhcp := edge.get((*at, "dhcp"))) is not None:
            return _EdgeVlan(at, dhcp_serves(dhcp), is_shared=False)
    if (vlan := profile.get(vlan_id)) is None:
        return None
    at = (*VLANS_FIELD, str(vlan_id))
    return _EdgeVlan(at, vlan.serves, is_shared=vlan.shared is not None)


def _reservation(fixed: FixedIp) -> tuple[str, IPv4Address]:
    return fixed.mac.lower(), fixed.address


def _named(fixed: Iterable[tuple[object, object]]) -> str:
    """Each fixed IP, given with its MAC address, as a message shows them."""
    return ", ".join(f"{address} ({mac})" for address, mac in fixed)


def _line(address: Json, fixed: Iterable[FixedIp]) -> str | None:
    """The line that states *fixed* beside *address*; None if no file can."""
    rows: list[Json] = [f.model_dump(mode="json", exclude_defaults=True) for f in fixed]
    try:
        _ = EdgeVlan.model_validate({"address": address, "fixed": rows})
    except ValidationError:
        return None
    return dump_yaml({"fixed": rows}, one_line=True).strip()[1:-1]


def _loss(row: Mapping[str, Json], wanted: Leaves, at: FieldPath) -> str | None:
    """What *row* stores that the settings *wanted* at *at* lack, and what to do."""
    stored = fixed_ips("edge row", row)
    if isinstance(stored, Unrepresentable):
        return f"{stored.reason}; {_REMOVE}"
    stated = [
        FixedIp.model_validate(fixed) for fixed in rows_at(wanted.get((*at, "fixed")))
    ]
    kept = {_reservation(fixed) for fixed in stated}
    lost = [fixed for fixed in stored if _reservation(fixed) not in kept]
    if not lost:
        return None
    what = _named((fixed.address, fixed.mac) for fixed in lost)
    line = _line(wanted.get((*at, "address")), (*stated, *lost))
    if line is None:
        return f"{what}; {_REMOVE}"
    keep = "or keep them with this line in the VLAN's entry here"
    return f"{what}; {_REMOVE}, {keep}: {line}"


def _shown(row: Mapping[str, Json]) -> str:
    """The fixed IPs that VLAN *row* stores, or why they cannot be read."""
    rows = rows_at(dict(row), "fixedIp")
    if rows and all(fixed.get("lanIp") and fixed.get("macAddress") for fixed in rows):
        return _named((fixed["lanIp"], fixed["macAddress"]) for fixed in rows)
    read = fixed_ips("edge row", row)
    if isinstance(read, Unrepresentable):
        return read.reason
    return _named((fixed.address, fixed.mac) for fixed in read)


class _StoredVlan(NamedTuple):
    """An edge's VLAN row that holds fixed IPs, and what the run makes of it."""

    vlan_id: int
    row: dict[str, Json]
    now: _EdgeVlan | None
    """The VLAN after the run; None if the edge then has none that can be read."""
    is_hidden: bool
    """Whether no file shows the fixed IPs before the run, as DHCP is not served."""
    was_shared: bool
    is_unread: bool
    """Whether the edge's values of the VLAN cannot be read."""
    leaves_with_profile: bool
    """Whether the profile's write removes the row, as the VLAN leaves the profile."""
    goes_before_move: bool
    """Whether a write of the profile that the edge leaves removes the row first."""

    @property
    def label(self) -> str:
        return vlan_label(self.vlan_id, row_name(self.row))

    def outside(self, network: IPv4Network) -> str:
        """The stored fixed IPs outside *network*; empty if there are none."""
        found: list[tuple[object, object]] = []
        for row in rows_at(self.row, "fixedIp"):
            ip = ipv4_interface("fixed IP", str(row.get("lanIp")), 32)
            if not isinstance(ip, Unrepresentable) and ip.ip not in network:
                found.append((ip.ip, row.get("macAddress")))
        return _named(found)


def _settings_held(run: ProposedRun, edge: EdgeOnProfile) -> bool:
    return holding("Edge", held_in(run.seen, edge.key), "deviceSettings") is not None


def _loses_before_move(run: ProposedRun, edge: EdgeOnProfile) -> Collection[int]:
    """The VLANs that the profile *edge* leaves loses while the edge is still on it.

    A write that only removes comes after the move.
    """
    if edge.left is None:
        return ()
    write = run.settings_write(ResourceKey("Profile", edge.left))
    if write is None or write.phase == "remove":
        return ()
    return edge.before.keys() - edge.left_after.keys()


def _stored_vlans(run: ProposedRun, edge: EdgeOnProfile) -> Iterator[_StoredVlan]:
    held = held_in(run.seen, edge.key)
    all_held = _settings_held(run, edge)
    stored = observed_flat(run.seen.get(edge.key)).leaves
    wanted = run.after.settings(edge.key).leaves
    lost_first = _loses_before_move(run, edge)
    for row in networks(edge.wire):
        if (vlan_id := vlan_id_of(row)) is None or not row.get("fixedIp"):
            continue
        was = _edge_vlan(stored, edge.before, vlan_id)
        yield _StoredVlan(
            vlan_id,
            row,
            _edge_vlan(wanted, edge.after, vlan_id),
            is_hidden=was is not None and not was.serves,
            was_shared=was is not None and was.is_shared,
            is_unread=all_held or any((*at, str(vlan_id)) in held for at in VLAN_MAPS),
            leaves_with_profile=row.get("override") is not True
            and vlan_id in edge.before
            and vlan_id not in edge.after,
            goes_before_move=row.get("override") is not True and vlan_id in lost_first,
        )


def _dropped(edge: EdgeOnProfile, vlan: _StoredVlan) -> str:
    """The fixed IPs that a write of *edge* drops, as *vlan* is shared; else empty."""
    after = edge.after.get(vlan.vlan_id)
    if vlan.now is None or not vlan.now.is_shared or after is None:
        return ""
    if after.shared is None or isinstance(
        fixed_ips("edge row", vlan.row), Unrepresentable
    ):
        return ""
    return vlan.outside(after.shared)


def _is_written(
    run: ProposedRun, edge: EdgeOnProfile, vlans: Iterable[_StoredVlan]
) -> bool:
    """Whether the run sends the settings of *edge*, whose stored rows are *vlans*."""
    return run.settings_write(edge.key) is not None or (
        run.schedules_settings(edge.key) and any(_dropped(edge, vlan) for vlan in vlans)
    )


def _rebuilt(edge: EdgeOnProfile, vlan: _StoredVlan) -> tuple[str, str] | None:
    """Why the run removes the row of *vlan* and makes it anew, and what to do."""
    if vlan.leaves_with_profile:
        return "making it the edge's own would remove them", _REMOVE
    if vlan.goes_before_move:
        first = f"taking the VLAN off profile {edge.left} before the edge leaves it"
        advice = f"{_REMOVE}, or move the edge in a run before"
        return f"{first} would remove them", advice
    return None


def _vlan_problem(
    edge: EdgeOnProfile, vlan: _StoredVlan, wanted: Leaves, *, is_written: bool
) -> tuple[FieldPath, str] | None:
    """Where the file of *edge* loses or strands fixed IPs of *vlan*, and a message."""
    now = vlan.now
    inherited = (*VLANS_FIELD, str(vlan.vlan_id), "address")
    if now is None or (vlan.is_unread and inherited not in wanted):
        return None
    # `shared_vlan_problems` covers a VLAN that the edge already inherits.
    if now.is_shared and vlan.row.get("override") is not True:
        return None
    found = f"the VCO stores fixed IPs of {vlan.label} on this edge that no file shows"
    is_unseen = vlan.is_hidden or vlan.is_unread
    fixed, address = (*now.at, "fixed"), (*now.at, "address")
    if now.serves:
        if is_unseen and (loss := _loss(vlan.row, wanted, now.at)):
            why = "with its DHCP server on the run would remove them"
            return fixed, f"{found}, and {why}: {loss}"
        return None
    if now.is_shared:
        if is_unseen and (loss := _loss(vlan.row, wanted, now.at)):
            why = "the run would remove them as it gives the VLAN back to the profile"
            return fixed, f"{found}, and {why}, which shares it: {loss}"
        return None
    if (rebuilt := _rebuilt(edge, vlan)) is not None:
        why, advice = rebuilt
        message = f"{found}, and {why}: {_shown(vlan.row)}; {advice}"
        return (fixed, message) if is_unseen else None
    if is_written and isinstance(stated := wanted.get(address), str):
        network = IPv4Interface(stated).network
        if outside := vlan.outside(network):
            why = "refuses the edge's settings while they are outside"
            return address, f"{found}, and {why} {network}: {outside}; {_REMOVE}"
    return None


def _edge_problems(
    run: ProposedRun, edge: EdgeOnProfile
) -> Iterator[tuple[FieldPath, str]]:
    """Where the file of *edge* loses or strands stored fixed IPs, and the message."""
    if _settings_held(run, edge):
        return
    wanted = run.after.settings(edge.key).leaves
    vlans = [*_stored_vlans(run, edge)]
    is_written = _is_written(run, edge, vlans)
    for vlan in vlans:
        problem = _vlan_problem(edge, vlan, wanted, is_written=is_written)
        if problem is not None:
            yield problem


def hidden_fixed_ip_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each edge VLAN whose fixed IPs that no file shows the run would lose or strand.

    `shared_vlan_problems` covers a VLAN that the run shares; `lost_fixed_ips` names
    what goes without a refusal.
    """
    for edge in edges_on_profiles(run):
        for path, message in _edge_problems(run, edge):
            yield Problem(run.documents.files.get(edge.key), render_path(path), message)


class LostFixedIps(NamedTuple):
    """Fixed IPs that no file shows and that a run removes."""

    edge: ResourceKey
    what: str
    """What an apply does to them, as a message says it."""


def _gone(label: str, row: Mapping[str, Json], which: str = "no file shows") -> str:
    """That the VLAN *label* of *row* leaves the edge with fixed IPs *which* says of."""
    return (
        f"removes {label} from the edge, and with it fixed IPs that {which}:"
        f" {_shown(row)}"
    )


def _lost(edge: EdgeOnProfile, vlan: _StoredVlan, *, is_written: bool) -> str | None:
    """What the run does to the fixed IPs of *vlan* that it removes, if it does."""
    if vlan.now is None:
        which = "the files may not show" if vlan.is_unread else "no file shows"
        goes = vlan.leaves_with_profile if vlan.is_unread else vlan.is_hidden
        return _gone(vlan.label, vlan.row, which) if goes else None
    is_unseen = vlan.is_hidden or vlan.was_shared
    if not is_written or not is_unseen or not (dropped := _dropped(edge, vlan)):
        return None
    return (
        f"writes the edge without fixed IPs of {vlan.label} that no file shows, as the"
        f" VCO takes none outside the VLAN's shared network: {dropped}"
    )


def lost_fixed_ips(run: ProposedRun) -> Iterator[LostFixedIps]:
    """The fixed IPs of the files' edges that no file shows and that the run removes."""
    for edge in edges_on_profiles(run):
        vlans = [*_stored_vlans(run, edge)]
        is_written = _is_written(run, edge, vlans)
        for vlan in vlans:
            if (what := _lost(edge, vlan, is_written=is_written)) is not None:
                yield LostFixedIps(edge.key, what)


async def _lost_on(
    run: ProposedRun, record: Mapping[str, Json], leaving: StatedVlans
) -> list[str]:
    """What the run does to the fixed IPs of *leaving* VLANs on the edge of *record*."""
    try:
        edge = await run.edges.wire(record)
    except ObserveError as error:
        labels = ", ".join(vlan.label for vlan in leaving.values())
        gone = f"removes {labels} from the edge, and any fixed IPs with it"
        return [f"{gone}, which cannot be shown: {error}"]
    return [
        _gone(vlan_label(vlan_id, row_name(row)), row)
        for row in networks(edge)
        if (vlan_id := vlan_id_of(row)) is not None
        and vlan_id in leaving
        and row.get("override") is not True
        and row.get("fixedIp")
    ]


async def lost_on_other_edges(run: ProposedRun) -> tuple[LostFixedIps, ...]:
    """The fixed IPs that the run removes from edges that are not in the files.

    An edge is read only if its profile loses a VLAN; one that cannot be read is named
    too. One that the run deletes is left out.
    """
    named = run.documents.edges.keys() | removed_edges(run.plan)
    left_out = {
        vco_id(wire.record)
        for name, wire in run.snapshot.edges.items()
        if name in named
    }
    lost: list[LostFixedIps] = []
    for name in run.documents.profiles.keys() & run.snapshot.profiles.keys():
        if not (leaving := vlans_leaving(run, name)):
            continue
        for record in await run.edges.records_on(ResourceKey("Profile", name)):
            if vco_id(record) not in left_out:
                key = ResourceKey("Edge", vco_name(record))
                whats = await _lost_on(run, record, leaving)
                lost += (LostFixedIps(key, what) for what in whats)
    return tuple(sorted(lost, key=lambda each: resource_order(each.edge)))
