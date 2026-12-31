"""Fixed IPs that a run would remove from an edge although no file shows them.

The VCO keeps a VLAN's fixed IPs while its DHCP server is off, when a file cannot state
them. Writing the edge with the server on replaces them with those of its file.
"""

from collections.abc import Iterator, Mapping
from ipaddress import IPv4Address, IPv4Interface
from typing import NamedTuple

from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.helpers import rows_at
from pyvelo.manage.bindings.vlan_override_rows import fixed_ips
from pyvelo.manage.bindings.vlans_get import networks, row_name, vlan_id_of
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.checks.stated_vlans import (
    EdgeOnProfile,
    StatedVlans,
    dhcp_serves,
    edges_on_profiles,
)
from pyvelo.manage.flatten import FieldPath, Leaves, render_path
from pyvelo.manage.model.edge_overrides import LOCAL_VLANS, VLAN_MAPS, VLAN_OVERRIDES
from pyvelo.manage.model.edge_vlans import FixedIp
from pyvelo.manage.model.vlan import VLANS_FIELD, vlan_label
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import held_in, observed_flat
from pyvelo.manage.steps import holding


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


def _loss(row: Mapping[str, Json], wanted: Leaves, at: FieldPath) -> str | None:
    """What *row* stores that the settings *wanted* at *at* lack, and what to do."""
    remove = "remove them in the VCO first"
    stored = fixed_ips("edge row", row)
    if isinstance(stored, Unrepresentable):
        return f"{stored.reason}; {remove}"
    stated = map(FixedIp.model_validate, rows_at(wanted.get((*at, "fixed"))))
    kept = {_reservation(fixed) for fixed in stated}
    lost = [fixed for fixed in stored if _reservation(fixed) not in kept]
    if not lost:
        return None
    address = wanted.get((*at, "address"))
    if isinstance(address, str):
        network = IPv4Interface(address).network
        if all(fixed.address in network for fixed in lost):
            remove = f"state them here or {remove}"
    return f"{', '.join(f'{fixed.address} ({fixed.mac})' for fixed in lost)}; {remove}"


def _losses(run: ProposedRun, edge: EdgeOnProfile) -> Iterator[tuple[FieldPath, str]]:
    """Where the file of *edge* lacks stored fixed IPs, and the message for each."""
    held = held_in(run.seen, edge.key)
    if holding("Edge", held, "deviceSettings") is not None:
        return
    stored = observed_flat(run.seen.get(edge.key)).leaves
    wanted = run.after.settings(edge.key).leaves
    for row in networks(edge.wire):
        if (vlan_id := vlan_id_of(row)) is None:
            continue
        is_unread = any((*at, str(vlan_id)) in held for at in VLAN_MAPS)
        if is_unread and (*VLANS_FIELD, str(vlan_id), "address") not in wanted:
            continue
        was = _edge_vlan(stored, edge.before, vlan_id)
        now = _edge_vlan(wanted, edge.after, vlan_id)
        if now is None or not now.serves or now.is_shared:
            continue
        if not is_unread and (was is None or was.serves):
            continue
        if (loss := _loss(row, wanted, now.at)) is not None:
            vlan = vlan_label(vlan_id, row_name(row))
            message = (
                f"the VCO stores fixed IPs of {vlan} on this edge that no file shows,"
                f" and with its DHCP server on the run would remove them: {loss}"
            )
            yield (*now.at, "fixed"), message


def hidden_fixed_ip_problems(run: ProposedRun) -> Iterator[Problem]:
    """Each edge VLAN given a DHCP server while it stores fixed IPs no file shows.

    `shared_vlan_problems` covers a VLAN that is shared after the run.
    """
    for edge in edges_on_profiles(run):
        for path, message in _losses(run, edge):
            yield Problem(run.documents.files.get(edge.key), render_path(path), message)
