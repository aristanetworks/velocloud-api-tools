"""An edge's switched rows that take over a profile port, and the ports of its VLANs.

Take-over row: the profile's switched row for the port, `override: true`, with the
    override's mode, VLAN IDs and untagged VLAN; a disabled override sets
    `disabled: true` and keeps the VLANs that the profile's row had when it was made.
    Only take-over rows are stored, and the VCO lays each over the profile's row of
    its name whatever its `override`.
Effective ports: the edge's switched rows, then the profile's rows it does not
    take over as switched or routed, or join to a LAG; a VLAN row lists the enabled
    ones that carry its VLAN ID.
"""

from collections.abc import Mapping, Sequence
from typing import Final, Literal

from pyvelo.core.json import Json, copy_json, dig, is_dict, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import (
    NOT_YET,
    as_list,
    as_object,
    edge_profile_data,
    module_data,
    named_row,
    override_change,
    rows_at,
    stored_models,
    with_named,
    without_named,
)
from pyvelo.manage.bindings.interface_rows import RowContext, read_switched
from pyvelo.manage.bindings.interfaces_put import ROUTED, SWITCHED, set_switched
from pyvelo.manage.bindings.override_rows import (
    hidden_refusal,
    profile_row,
    take_over_refusal,
)
from pyvelo.manage.bindings.put_helpers import edge_family_of
from pyvelo.manage.bindings.vlans_get import (
    is_local,
    override_networks,
    vlan_id_of,
    vlan_names,
)
from pyvelo.manage.model.common import lag_ports
from pyvelo.manage.model.edge_overrides import Lag, PortOverride, SwitchedOverride
from pyvelo.manage.model.profile import Disabled, Routed
from pyvelo.manage.snapshot import EdgeWire, ProfileWire

_VLAN_KEYS: Final = ("portMode", "vlanIds", "untaggedVlan")
"""What a disabled port keeps from before, whatever the profile's row then gets."""


def _profile_switched_rows(wire: EdgeWire, family: str) -> list[dict[str, Json]]:
    data = edge_profile_data(wire, "deviceSettings")
    return rows_at(data, "models", family, *SWITCHED)


def edge_switched_rows(data: dict[str, Json]) -> list[dict[str, Json]]:
    """The switched port rows in an edge's device settings data *data*."""
    return rows_at(data, *SWITCHED)


def named_switched_rows(data: dict[str, Json]) -> dict[str, dict[str, Json]]:
    """The rows of `edge_switched_rows` by port name."""
    rows = edge_switched_rows(data)
    return {name: row for row in rows if isinstance(name := row.get("name"), str)}


def vlans_in_row(row: Mapping[str, Json]) -> frozenset[int]:
    """The VLANs a switched port row names; a disabled one keeps those of before."""
    carried = (*as_list(row.get("vlanIds")), row.get("untaggedVlan"))
    return frozenset(n for v in carried if (n := whole(v)) is not None)


def edge_routed_overrides(data: dict[str, Json]) -> list[dict[str, Json]]:
    """The routed port rows that take over a profile port in an edge's *data*."""
    return [row for row in rows_at(data, *ROUTED) if row.get("override") is True]


def lag_member_rows(data: dict[str, Json]) -> list[dict[str, Json]]:
    """The routed rows of the ports that join a LAG in an edge's *data*."""
    return [row for row in rows_at(data, *ROUTED) if row.get("slave") is True]


def is_access_row(row: Mapping[str, Json] | None) -> bool:
    """Whether the switched *row* is an enabled access port."""
    return (
        row is not None
        and row.get("portMode") == "access"
        and row.get("disabled") is not True
    )


def profile_switched_row(
    wire: EdgeWire, family: str, port: str
) -> dict[str, Json] | None:
    """The switched row of *port* in the profile's block for *family*, if it has one."""
    return profile_row(wire, family, port, rows=SWITCHED)


type TakenOverAs = Literal["routed", "switched", "access", "trunk", "disabled"]


def capability_refusal(
    wire: EdgeWire, family: str, port: str, mode: TakenOverAs
) -> str | None:
    """Why *port* cannot be taken over as *mode*: it would change switched or routed."""
    routed = profile_row(wire, family, port) is not None
    switched = profile_switched_row(wire, family, port) is not None
    if mode == "routed":
        if routed or not switched:
            return None
        return f"the profile's port is switched; overriding it as routed {NOT_YET}"
    if switched:
        return None
    if routed:
        return f"the profile's port is routed; overriding it as {mode} {NOT_YET}"
    return "the profile has no row for this port"


def override_refusal(
    wire: EdgeWire, family: str, port: str, mode: PortOverride | Lag
) -> str | None:
    """Why *port* cannot be taken over as *mode*, or None when it can."""
    is_lag = port in lag_ports(family)
    if not isinstance(mode, Routed) and not is_lag:
        return capability_refusal(wire, family, port, mode.mode)
    if reason := capability_refusal(wire, family, port, "routed"):
        return reason
    made = profile_row(wire, family, port)
    if made is None:
        return "the profile has no routed row for this port"
    return take_over_refusal(made) or (hidden_refusal(made) if is_lag else None)


def port_vlan_names(wire: EdgeWire) -> dict[int, str]:
    """The names of the VLANs edge port rows may carry: the profile's and local ones."""
    found = {} if wire.profile is None else vlan_names(wire.profile)
    for row in override_networks(wire):
        vlan_id, name = vlan_id_of(row), row.get("name")
        if is_local(row, found) and vlan_id is not None and isinstance(name, str):
            found[vlan_id] = name
    return found


def _is_disabled_override(row: Mapping[str, Json] | None) -> bool:
    return (
        row is not None and row.get("override") is True and row.get("disabled") is True
    )


def put_switched_override(
    wire: EdgeWire,
    module: dict[str, Json],
    port: str,
    mode: SwitchedOverride,
) -> None:
    """Set the switched row on the working module."""
    family = edge_family_of(wire)
    made = profile_switched_row(wire, family, port)
    if made is None:
        raise PutError(f"the profile has no switched row for port {port}")
    stored = named_row(edge_switched_rows(as_object(module.get("data"))), port)
    if isinstance(mode, Disabled) and _is_disabled_override(stored):
        return
    row = switched_override_row(made, mode)

    _ = given_back_routed(module, port)
    _ = rewritten(module, SWITCHED, port, row)


def rewritten(
    module: dict[str, Json],
    path: tuple[str, ...],
    port: str,
    row: dict[str, Json] | None,
) -> bool:
    """Whether *port*'s row at *path* in *module* changed on being made *row*.

    None drops the row; a dropped last row leaves the list empty, as the VCO stores.
    """
    *parent, key = path
    block = dig(as_object(module.get("data")), *parent)
    if not is_dict(block):
        if row is None:
            return False
        raise PutError(f"device settings have no {'.'.join(parent)} block")
    rows = as_list(block.get(key))
    new = without_named(rows, port) if row is None else with_named(rows, port, row)
    if new == rows:
        return False
    block[key] = new
    return True


def given_back_switched(module: dict[str, Json], port: str) -> bool:
    """Drop *port*'s switched row from edge device settings *module*, if it has one."""
    return rewritten(module, SWITCHED, port, None)


def given_back_routed(module: dict[str, Json], port: str) -> bool:
    """Drop *port*'s routed row from edge device settings *module*, if it has one."""
    return rewritten(module, ROUTED, port, None)


def given_back_other(module: dict[str, Json], port: str) -> bool:
    """Drop *port*'s switched row, or its row as a LAG's member, if it has one."""
    if named_row(lag_member_rows(as_object(module.get("data"))), port) is not None:
        return given_back_routed(module, port)
    return given_back_switched(module, port)


def switched_override_row(
    made: Mapping[str, Json], mode: SwitchedOverride
) -> dict[str, Json]:
    """The take-over row of profile row *made* stating *mode*."""
    row = copy_json(dict(made))
    if isinstance(mode, Disabled):
        row["disabled"] = True
    else:
        set_switched(row, mode)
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
    expected = switched_override_row(made, mode)
    hidden = _VLAN_KEYS if isinstance(mode, Disabled) else ()
    return override_change(label, row, expected, (), ignored=hidden) or mode


def names_taken_over(data: dict[str, Json]) -> frozenset[str]:
    """The ports that rows of an edge's *data* take over, a LAG's members among them."""
    rows = (*edge_switched_rows(data), *edge_routed_overrides(data))
    return frozenset(name for row in rows if isinstance(name := row.get("name"), str))


def _effective(
    profile_rows: Sequence[Mapping[str, Json]], data: dict[str, Json]
) -> list[Mapping[str, Json]]:
    taken = names_taken_over(data)
    return [
        *edge_switched_rows(data),
        *(row for row in profile_rows if row.get("name") not in taken),
    ]


def _carrying(ports: Sequence[Mapping[str, Json]], vlan_id: int | None) -> list[str]:
    return [
        name
        for row in ports
        if isinstance(name := row.get("name"), str)
        and row.get("disabled") is not True
        and vlan_id in as_list(row.get("vlanIds"))
    ]


def vlan_ports(wire: EdgeWire, vlan_id: int) -> list[str]:
    """The edge's effective ports that carry *vlan_id*, its own rows first."""
    profile = _profile_switched_rows(wire, edge_family_of(wire))
    data = module_data(wire, "deviceSettings")
    return _carrying(_effective(profile, data), vlan_id)


def profile_vlan_ports(wire: ProfileWire, family: str, vlan_id: int) -> list[str]:
    """The profile's enabled ports of *family* that carry *vlan_id*."""
    return _carrying(rows_at(stored_models(wire).get(family), *SWITCHED), vlan_id)


def reconcile_vlan_ports(wire: EdgeWire, module: dict[str, Json]) -> None:
    """List the effective ports on each VLAN after all port edits.

    A row that already lists those ports, in any order, keeps its list.
    """
    profile = _profile_switched_rows(wire, edge_family_of(wire))

    data = as_object(module.get("data"))
    ports = _effective(profile, data)
    for row in rows_at(data, "lan", "networks"):
        carried = _carrying(ports, vlan_id_of(row))
        if set(map(str, as_list(row.get("interfaces")))) != set(carried):
            row["interfaces"] = [*carried]
