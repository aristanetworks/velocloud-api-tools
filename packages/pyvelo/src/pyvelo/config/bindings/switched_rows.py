"""An edge's switched rows that take over a profile port, and the ports of its VLANs.

Take-over row: the profile's switched row for the port, `override: true`, with the
    override's mode, VLAN IDs and untagged VLAN; a disabled override keeps the
    profile's VLANs and sets `disabled: true`. Only take-over rows are stored, and
    the VCO lays each over the profile's row of its name whatever its `override`.
Effective ports: the edge's switched rows, then the profile's rows it does not
    take over; a VLAN row lists the enabled ones that carry its VLAN ID.
"""

from collections.abc import Mapping, Sequence

from pyvelo.config.bindings.base import Read, Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.helpers import (
    as_list,
    as_object,
    edge_profile_data,
    first_difference,
    module_data,
    rows_at,
)
from pyvelo.config.bindings.interface_rows import RowContext, read_switched
from pyvelo.config.bindings.interfaces_put import SWITCHED, set_switched
from pyvelo.config.bindings.override_rows import NOT_YET, profile_row
from pyvelo.config.bindings.put_helpers import edge_family_of, lan_block, with_module
from pyvelo.config.bindings.vlans_get import networks, vlan_id_of, vlan_names
from pyvelo.config.flatten import render_path, render_value
from pyvelo.config.model.edge_overrides import PortOverride, SwitchedOverride
from pyvelo.config.model.profile import Disabled, Routed
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, copy_json, is_dict


def _profile_switched_rows(wire: EdgeWire, family: str) -> list[dict[str, Json]]:
    data = edge_profile_data(wire, "deviceSettings")
    return rows_at(data, "models", family, *SWITCHED)


def edge_switched_rows(data: dict[str, Json]) -> list[dict[str, Json]]:
    """The switched port rows in an edge's device settings data *data*."""
    return rows_at(data, "lan", "interfaces")


def profile_switched_row(
    wire: EdgeWire, family: str, port: str
) -> dict[str, Json] | None:
    """The switched row of *port* in the profile's block for *family*, if it has one."""
    return profile_row(wire, family, port, rows=SWITCHED)


def capability_refusal(
    wire: EdgeWire, family: str, port: str, mode: PortOverride
) -> str | None:
    """Why *port* cannot be taken over as *mode*: it would change switched or routed."""
    routed = profile_row(wire, family, port) is not None
    switched = profile_switched_row(wire, family, port) is not None
    if isinstance(mode, Routed):
        if routed or not switched:
            return None
        return f"the profile's port is switched; overriding it as routed {NOT_YET}"
    if switched:
        return None
    if routed:
        return f"the profile's port is routed; overriding it as {mode.mode} {NOT_YET}"
    return "the profile has no row for this port"


def port_vlan_names(wire: EdgeWire) -> dict[int, tuple[str, ...]]:
    """The VLAN names edge port rows may mean by ID: the profile's and local ones."""
    found = {} if wire.profile is None else vlan_names(wire.profile)
    for row in networks(wire):
        vlan_id, name = vlan_id_of(row), row.get("name")
        local = row.get("override") is True and vlan_id not in found
        if local and vlan_id is not None and isinstance(name, str):
            found[vlan_id] = (name,)
    return found


def _ids(names: Mapping[int, tuple[str, ...]]) -> dict[str, int]:
    return {name: vlan_id for vlan_id, found in names.items() for name in found}


def put_switched_override(
    wire: EdgeWire, family: str, port: str, mode: SwitchedOverride
) -> EdgeWire:
    """*wire* with *port*'s switched row taking over the profile's row as *mode*."""
    made = profile_switched_row(wire, family, port)
    if made is None:
        raise PutError(f"the profile has no switched row for port {port}")
    row = switched_override_row(made, mode, _ids(port_vlan_names(wire)))

    def change(module: dict[str, Json]) -> None:
        _ = given_back_routed(module, port)
        lan = lan_block(module)
        rows = [r for r in as_list(lan.get("interfaces")) if is_dict(r)]
        names = [r.get("name") for r in rows]
        lan["interfaces"] = (
            [row if r.get("name") == port else r for r in rows]
            if port in names
            else [*rows, row]
        )

    return with_module(wire, "deviceSettings", change)


def _dropped(block: dict[str, Json], key: str, port: str) -> bool:
    rows = as_list(block.get(key))
    kept = [r for r in rows if not (is_dict(r) and r.get("name") == port)]
    if len(kept) == len(rows):
        return False
    block[key] = kept
    return True


def given_back_switched(module: dict[str, Json], port: str) -> bool:
    """Drop *port*'s switched row from edge device settings *module*, if it has one.

    With no row left the list is written empty, which the VCO stores as sent.
    """
    lan = as_object(as_object(module.get("data")).get("lan"))
    return _dropped(lan, "interfaces", port)


def given_back_routed(module: dict[str, Json], port: str) -> bool:
    """Drop *port*'s routed row from edge device settings *module*, if it has one."""
    return _dropped(as_object(module.get("data")), "routedInterfaces", port)


def switched_override_row(
    made: Mapping[str, Json], mode: SwitchedOverride, ids: Mapping[str, int]
) -> dict[str, Json]:
    """The take-over row of profile row *made* stating *mode*, VLANs by their *ids*."""
    row = copy_json(dict(made))
    if isinstance(mode, Disabled):
        row["disabled"] = True
    else:
        set_switched(row, mode, ids)
    row["override"] = True
    return row


def read_switched_override(
    label: str, raw: Mapping[str, Json], made: Mapping[str, Json], at: RowContext
) -> Read[SwitchedOverride]:
    """Edge row *raw*, which takes over profile row *made*, or why not."""
    row = copy_json(dict(raw)) | {"override": True}
    mode = (
        Disabled(mode="disabled")
        if row.get("disabled") is True
        else read_switched(label, row, at)
    )
    if isinstance(mode, Unrepresentable):
        return mode
    expected = switched_override_row(made, mode, _ids(at.vlans))
    if difference := first_difference(row, expected):
        path, found, wanted = difference
        return Unrepresentable(
            f"{label}: {render_path(path)} is {render_value(found)}, not"
            f" {render_value(wanted)}; an override that changes it {NOT_YET}"
        )
    return mode


def _effective(
    profile_rows: Sequence[Mapping[str, Json]], edge_rows: Sequence[Mapping[str, Json]]
) -> list[Mapping[str, Json]]:
    taken = {name for row in edge_rows if isinstance(name := row.get("name"), str)}
    return [*edge_rows, *(row for row in profile_rows if row.get("name") not in taken)]


def _carrying(ports: Sequence[Mapping[str, Json]], vlan_id: int | None) -> list[Json]:
    return [
        name
        for row in ports
        if isinstance(name := row.get("name"), str)
        and row.get("disabled") is not True
        and vlan_id in as_list(row.get("vlanIds"))
    ]


def vlan_ports(wire: EdgeWire, vlan_id: int) -> list[Json]:
    """The edge's effective ports that carry *vlan_id*, its own rows first."""
    profile = _profile_switched_rows(wire, edge_family_of(wire))
    edge = edge_switched_rows(module_data(wire, "deviceSettings"))
    return _carrying(_effective(profile, edge), vlan_id)


def with_vlan_ports[W: EdgeWire](wire: W) -> W:
    """*wire* with each VLAN row listing the effective ports that carry its VLAN.

    A row that already lists those ports, in any order, keeps its list.
    """
    profile = _profile_switched_rows(wire, edge_family_of(wire))

    def change(module: dict[str, Json]) -> None:
        data = as_object(module.get("data"))
        ports = _effective(profile, edge_switched_rows(data))
        for row in rows_at(data, "lan", "networks"):
            carried = _carrying(ports, vlan_id_of(row))
            if set(map(str, as_list(row.get("interfaces")))) != set(map(str, carried)):
                row["interfaces"] = carried

    return with_module(wire, "deviceSettings", change)
