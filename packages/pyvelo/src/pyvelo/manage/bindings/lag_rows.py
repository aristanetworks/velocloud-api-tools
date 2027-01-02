"""An edge's LAGs: their rows and the rows of the ports that join them.

LAG row: the take-over row of the profile's LAG with its members in `slaveInterfaces`;
    it overrides even without members. A disabled one keeps the profile's settings.
Member row: one constant row, `slave: true`, whatever the profile's port is; so what
    the port was before it joined is lost, and leaving gives it the profile's settings.
"""

from collections import Counter
from collections.abc import Iterable, Mapping

from pyvelo.core.json import Json, merged
from pyvelo.manage.bindings.base import PerKey, Read, Unrepresentable
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.helpers import (
    module_data,
    named_row,
    override_change,
    rows_at,
    segment_ids,
)
from pyvelo.manage.bindings.interfaces_put import ROUTED, port_segment_id
from pyvelo.manage.bindings.override_rows import (
    disabled_row,
    hidden_refusal,
    inherited_row,
    override_row,
    profile_row,
    read_disabled,
    read_override_as,
    with_vnf_insertion,
)
from pyvelo.manage.bindings.put_helpers import edge_family_of, stamped
from pyvelo.manage.bindings.resources_get import edge_family
from pyvelo.manage.bindings.switched_rows import (
    given_back_switched,
    override_refusal,
    rewritten,
)
from pyvelo.manage.model.common import lag_ports, lan_ports
from pyvelo.manage.model.edge_overrides import (
    EdgeInterface,
    Lag,
    LagLan,
    LagWan,
    members_of,
)
from pyvelo.manage.model.profile import Disabled
from pyvelo.manage.snapshot import EdgeWire
from pyvelo.wire.routed_rows import IGNORED
from pyvelo.wire.row_tables import ROUTED_ROW
from pyvelo.wire.take_over import TAKE_OVER_OF


def _member_row(port: str) -> dict[str, Json]:
    return stamped("lag_member_row") | {"name": port}


def _names(row: Mapping[str, Json]) -> list[str]:
    """The members LAG row *row* lists, in its order."""
    items = rows_at(dict(row), "slaveInterfaces")
    return [name for item in items if isinstance(name := item.get("name"), str)]


def _unread_member(
    family: str, port: str, rows: Iterable[dict[str, Json]], *, times: int
) -> Unrepresentable | None:
    label = f"port {port}"
    if times > 1:
        return Unrepresentable(f"{label}: LAGs list it as a member {times} times")
    row = named_row(rows, port)
    if row is None or port not in lan_ports(family):
        return Unrepresentable(f"{label}: a LAG's member that has no wired or SFP row")
    return override_change(label, row, _member_row(port), ROUTED_ROW, ignored=IGNORED)


def _read_lag(
    label: str,
    row: dict[str, Json],
    made: dict[str, Json] | None,
    segments: Mapping[int, str],
) -> Read[Lag]:
    """LAG row *row*, which takes over profile row *made*, or why not."""
    if row.get("override") is not True:
        return Unrepresentable(f"{label}: it has members and is not taken over")
    if made is not None and (reason := hidden_refusal(made)):
        return Unrepresentable(f"{label}: {reason}")
    if row.get("disabled") is True:
        return read_disabled(label, row, made, of="lag")
    members = tuple(_names(row))
    return read_override_as(
        label,
        row | {"slaveInterfaces": []},
        made,
        segments,
        of="lag",
        wan=lambda overlay, stated: LagWan(
            mode="wan", overlay=overlay, members=members, **stated
        ),
        lan=lambda segment, stated: LagLan(
            mode="lan", segment=segment, members=members, **stated
        ),
    )


def read_lags(wire: EdgeWire) -> PerKey[Lag]:
    """Each LAG the edge takes over or gives members, with those members' rows read."""
    family = edge_family(wire)
    if isinstance(family, Unrepresentable):
        return family
    rows = rows_at(module_data(wire, "deviceSettings"), *ROUTED)
    segments = segment_ids(wire)
    lags = lag_ports(family)
    listed = Counter(
        port for row in rows if row.get("name") in lags for port in _names(row)
    )
    found: dict[str, Read[Lag]] = {}
    for name in sorted(lags):
        row = named_row(rows, name)
        if row is None or not (row.get("override") is True or _names(row)):
            continue
        unread = (
            _unread_member(family, port, rows, times=listed[port])
            for port in _names(row)
        )
        found[name] = next(filter(None, unread), None) or _read_lag(
            f"port {name}", row, profile_row(wire, family, name), segments
        )
    return found


def stored_members(wire: EdgeWire) -> dict[str, str]:
    """The LAG that lists each member in the VCO, read or not."""
    family = edge_family(wire)
    lags = frozenset() if isinstance(family, Unrepresentable) else lag_ports(family)
    rows = rows_at(module_data(wire, "deviceSettings"), *ROUTED)
    return {
        port: str(row["name"])
        for row in rows
        if row.get("name") in lags
        for port in _names(row)
    }


def lag_of_ports(wire: EdgeWire, lags: PerKey[Lag]) -> dict[str, Read[str]]:
    """The LAG that each member joins, or why the LAG in *lags* cannot be read."""
    if isinstance(lags, Unrepresentable):
        return {}
    return {
        port: Unrepresentable(f"port {port} joins {name}: {lag.reason}")
        if isinstance(lag := lags[name], Unrepresentable)
        else name
        for port, name in stored_members(wire).items()
    }


def _members(want: Lag, stored: Mapping[str, Json]) -> list[Json]:
    """The items for *want*'s members: those *stored*, when they name the same ports."""
    if sorted(_names(stored)) == sorted(members_of(want)):
        return [*rows_at(dict(stored), "slaveInterfaces")]
    return [{"name": port} for port in members_of(want)]


def _lag_rows(
    wire: EdgeWire, module: dict[str, Json], name: str
) -> tuple[dict[str, Json], dict[str, Json]]:
    """LAG *name*'s row on the profile, and the edge's own; empty when it has none."""
    made = profile_row(wire, edge_family_of(wire), name)
    if made is None:
        raise PutError(f"the profile has no routed row for port {name}")
    return made, named_row(rows_at(module, "data", *ROUTED), name) or {}


def give_back_lag(wire: EdgeWire, module: dict[str, Json], name: str) -> None:
    """Give LAG *name* back to the profile, whose LAGs have no members."""
    made, stored = _lag_rows(wire, module, name)
    row = inherited_row(made, EdgeInterface(), stored=stored)
    _ = rewritten(module, ROUTED, name, merged(row, TAKE_OVER_OF["lag"]))


def put_lag(wire: EdgeWire, module: dict[str, Json], name: str, want: Lag) -> None:
    """Take LAG *name* over as *want*, with a row for each of its members.

    A port that leaves keeps its member row until it is written where it goes.
    """
    family = edge_family_of(wire)
    made, stored = _lag_rows(wire, module, name)
    if reason := override_refusal(wire, family, name, want):
        raise PutError(f"port {name}: {reason}")
    if isinstance(want, Disabled):
        row = disabled_row(made, of="lag", stored=stored)
    else:
        segment = port_segment_id(wire, want)
        row = override_row(made, want, segment, of="lag", stored=stored)
    row["slaveInterfaces"] = _members(want, stored)
    _ = rewritten(module, ROUTED, name, with_vnf_insertion(row, family))
    for port in members_of(want):
        _ = given_back_switched(module, port)
        _ = rewritten(module, ROUTED, port, _member_row(port))
