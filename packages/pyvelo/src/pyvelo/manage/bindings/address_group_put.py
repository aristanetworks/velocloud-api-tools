"""Writes of an address group's prefixes and domains: addresses first, then domains."""

from ipaddress import IPv4Network

from pyvelo.core.json import Json, copy_json
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.bindings.resources_get import (
    GroupEntries,
    address_group_domains,
    address_group_prefixes,
    split_entries,
)


def _stored(row: dict[str, Json]) -> tuple[dict[str, Json], GroupEntries]:
    written = copy_json(row)
    entries = split_entries(written)
    if isinstance(entries, Unrepresentable):
        raise PutError(entries.reason)
    return written, entries


def _with_data(
    written: dict[str, Json], addresses: list[Json], domains: list[dict[str, Json]]
) -> dict[str, Json]:
    written["data"] = [*addresses, *domains]
    return written


def put_address_group_prefixes(
    row: dict[str, Json], value: tuple[IPv4Network, ...], ctx: Desired
) -> dict[str, Json]:
    """A copy of group *row* holding the prefixes *value*, its domain rows kept."""
    del ctx
    if address_group_prefixes(row) == tuple(sorted(value)):
        return copy_json(row)
    written, stored = _stored(row)
    addresses: list[Json] = [
        stamped(
            "address_group_entry",
            ip=str(prefix.network_address),
            mask=str(prefix.netmask),
            rule_type="prefix",
        )
        for prefix in sorted(value)
    ]
    return _with_data(written, addresses, stored.domains)


def put_address_group_domains(
    row: dict[str, Json], value: tuple[str, ...], ctx: Desired
) -> dict[str, Json]:
    """A copy of group *row* holding the domains *value*, its address rows kept."""
    del ctx
    if address_group_domains(row) == tuple(sorted(value)):
        return copy_json(row)
    written, stored = _stored(row)
    domains: list[dict[str, Json]] = [{"domain": name} for name in sorted(value)]
    return _with_data(written, stored.addresses, domains)
