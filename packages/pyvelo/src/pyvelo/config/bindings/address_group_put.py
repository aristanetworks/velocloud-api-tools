"""Writes of an address group's prefixes and domains: addresses first, then domains."""

from ipaddress import IPv4Network

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.put_helpers import stamped
from pyvelo.config.bindings.resources_get import (
    GroupEntries,
    address_group_domains,
    address_group_prefixes,
    split_entries,
)
from pyvelo.core.json import Json, copy_json, is_dict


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


def entry_key(entry: Json) -> IPv4Network | str:
    """Identify a retained entry independently of its extra fields."""
    if not is_dict(entry):
        raise PutError("Unreadable entry")
    if "domain" in entry:
        if "ip" in entry or not isinstance(entry["domain"], str):
            raise PutError("Ambiguous domain")
        return entry["domain"].lower()
    known = {k: entry[k] for k in ("ip", "mask", "rule_type") if k in entry}
    parsed = address_group_prefixes({"data": [known]})
    if isinstance(parsed, Unrepresentable):
        raise PutError("Unreadable address")
    return parsed[0]


def new_entry(key: IPv4Network | str) -> dict[str, Json]:
    """The supported initial form of one additional group member."""
    if isinstance(key, str):
        return {"domain": key}
    return stamped(
        "address_group_entry",
        ip=str(key.network_address),
        mask=str(key.netmask),
        rule_type="prefix",
    )


def opaque_entry(entry: Json, key: IPv4Network | str) -> bool:
    """Whether removal could discard additional data."""
    fields = {"domain"} if isinstance(key, str) else {"ip", "mask", "rule_type"}
    return not is_dict(entry) or bool(entry.keys() - fields)


def _retained(rows: list[Json], wanted: frozenset[IPv4Network | str]) -> list[Json]:
    kept: list[Json] = []
    for entry in rows:
        key = entry_key(entry)
        if key in wanted:
            kept.append(entry)
        elif opaque_entry(entry, key):
            raise PutError("Cannot remove an opaque entry")
    return kept


def put_address_group_prefixes(
    row: dict[str, Json], value: tuple[IPv4Network, ...], ctx: Desired
) -> dict[str, Json]:
    """A copy of group *row* holding the prefixes *value*, its domain rows kept."""
    del ctx
    return edit_prefixes(row, value, retain=False)


def edit_prefixes(
    row: dict[str, Json], value: tuple[IPv4Network, ...], *, retain: bool
) -> dict[str, Json]:
    """Replace prefix membership, optionally keeping the original wire forms."""
    if address_group_prefixes(row) == tuple(sorted(value)):
        return copy_json(row)
    written, stored = _stored(row)
    kept = _retained(stored.addresses, frozenset(value)) if retain else []
    held = {entry_key(entry) for entry in kept}
    if retain and len(kept) == len(stored.addresses) and held == set(value):
        return written
    addresses: list[Json] = [
        *kept,
        *(new_entry(prefix) for prefix in sorted(value) if prefix not in held),
    ]
    return _with_data(written, addresses, stored.domains)


def put_address_group_domains(
    row: dict[str, Json], value: tuple[str, ...], ctx: Desired
) -> dict[str, Json]:
    """A copy of group *row* holding the domains *value*, its address rows kept."""
    del ctx
    return edit_domains(row, value, retain=False)


def edit_domains(
    row: dict[str, Json], value: tuple[str, ...], *, retain: bool
) -> dict[str, Json]:
    """Replace domain membership, retaining original spelling for partial edits."""
    if address_group_domains(row) == tuple(sorted(value)):
        return copy_json(row)
    written, stored = _stored(row)
    domains: list[dict[str, Json]] = []
    if retain:
        kept = _retained(list(stored.domains), frozenset(v.lower() for v in value))
        domains.extend(d for d in kept if is_dict(d))
    held = {entry_key(d) for d in domains}
    if (
        retain
        and len(domains) == len(stored.domains)
        and held == {v.lower() for v in value}
    ):
        return written
    domains.extend(
        new_entry(name) for name in sorted(value) if name.lower() not in held
    )
    return _with_data(written, stored.addresses, domains)
