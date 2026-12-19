"""Writes of an edge's own BGP in each segment named: neighbors and route filters."""

from collections.abc import Mapping
from ipaddress import IPv4Address
from uuid import uuid4

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.bgp_get import read_filter
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import as_object, rows_at
from pyvelo.config.bindings.put_helpers import (
    laid_over,
    put_keyed,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.model.edge import Bgp, FilterRule
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import Json, is_dict


def _rule(rule: FilterRule) -> dict[str, Json]:
    permit = rule.action == "permit"
    return {
        "match": {
            "type": "PREFIX",
            "value": str(rule.prefix),
            "exactMatch": rule.exact,
        },
        "action": {
            "type": "PERMIT" if permit else "DENY",
            "values": [{"type": "NONE", "value": ""}] if permit else [],
            "communityAdditive": False,
        },
    }


def _filter(id_: str, name: str, rules: list[Json], version: str) -> dict[str, Json]:
    return {"id": id_, "name": name, "rules": rules, "version": version}


def _with_ids(found: Json, ids: list[Json]) -> dict[str, Json]:
    kept = dict(as_object(found))
    kept["ids"] = ids
    return kept


def _rules_read(row: dict[str, Json]) -> tuple[FilterRule, ...] | None:
    found = read_filter(row)
    return None if isinstance(found, Unrepresentable) else found[2]


def _address(row: dict[str, Json]) -> str | None:
    if "neighborIp" not in row:
        return None
    try:
        return str(IPv4Address(row["neighborIp"]))
    except ValueError:
        return str(row["neighborIp"])


def _as_number(found: Json) -> int | None:
    try:
        return int(found) if isinstance(found, str) else None
    except ValueError:
        return None


def _filters(block: dict[str, Json], value: Bgp, version: str) -> list[dict[str, Json]]:
    rules = {name: [_rule(r) for r in found] for name, found in value.filters.items()}
    return put_keyed(
        rows_at(block, "filters"),
        value.filters,
        lambda row: str(row["name"]) if "name" in row else None,
        lambda row, want: _rules_read(row) == want,
        lambda row, _: row.update(
            rules=list[Json](rules[str(row["name"])]), version=version
        ),
        lambda name, _: (
            stamped("bgp_filter")
            | _filter(str(uuid4()), name, list[Json](rules[name]), version)
        ),
        ordered=True,
    )


def _ids(names: tuple[str, ...], ids: Mapping[str, Json], at: str) -> list[Json]:
    if missing := sorted(set(names) - set(ids)):
        raise PutError(f"neighbor {at}: no filter named {', '.join(missing)}")
    return [ids[name] for name in names]


def _neighbors(
    block: dict[str, Json], value: Bgp, filters: list[dict[str, Json]]
) -> list[dict[str, Json]]:
    ids = {str(row["name"]): row.get("id") for row in filters if "name" in row}
    wanted = {
        str(address): (
            str(neighbor.remote_as),
            _ids(neighbor.inbound, ids, str(address)),
            _ids(neighbor.outbound, ids, str(address)),
        )
        for address, neighbor in value.neighbors.items()
    }

    def same(row: dict[str, Json], want: tuple[str, list[Json], list[Json]]) -> bool:
        remote_as, inbound, outbound = want
        return (
            _as_number(row.get("neighborAS")) == int(remote_as)
            and as_object(row.get("inboundFilter")).get("ids") == inbound
            and as_object(row.get("outboundFilter")).get("ids") == outbound
        )

    def patch(row: dict[str, Json], want: tuple[str, list[Json], list[Json]]) -> None:
        remote_as, inbound, outbound = want
        row["neighborAS"] = remote_as
        row["inboundFilter"] = _with_ids(row.get("inboundFilter"), inbound)
        row["outboundFilter"] = _with_ids(row.get("outboundFilter"), outbound)

    def stamp(
        address: str, want: tuple[str, list[Json], list[Json]]
    ) -> dict[str, Json]:
        row = stamped("bgp_neighbor", id=str(uuid4()), neighborIp=address)
        patch(row, want)
        return row

    return put_keyed(
        rows_at(block, "neighbors"),
        wanted,
        _address,
        same,
        patch,
        stamp,
        ordered=False,
    )


def _on(entry: dict[str, Json], value: Bgp, version: str) -> None:
    defaults = stamped("bgp_block", neighbors=[], filters=[])
    found = entry.get("bgp")
    block = laid_over(found, defaults) if is_dict(found) else defaults
    block |= {"enabled": True, "override": True, "ASN": str(value.local_as)}
    if block.get("asn") is not None:
        del block["asn"]
    filters = _filters(block, value, version)
    if filters != block.get("filters"):
        entry["routeMapsVersion"] = version
    block["filters"] = list[Json](filters)
    block["neighbors"] = list[Json](_neighbors(block, value, filters))
    entry["bgp"] = block


def put_bgp(wire: EdgeWire, value: Mapping[str, Bgp | None], ctx: Desired) -> EdgeWire:
    """*wire* with BGP in each segment named made *value*; None turns it off."""
    return with_module(
        wire, "deviceSettings", lambda module: apply_bgp(module, value, ctx.version)
    )


def apply_bgp(
    module: dict[str, Json], value: Mapping[str, Bgp | None], version: str
) -> None:
    """Apply BGP to the working device settings."""
    data = as_object(module.get("data"))
    for segment, bgp in value.items():
        entry = segment_entry(data, segment, "deviceSettings")
        if bgp is not None:
            _on(entry, bgp, version)
        elif is_dict(block := entry.get("bgp")):
            block["enabled"] = False
