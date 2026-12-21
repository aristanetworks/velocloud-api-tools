"""Select switching, routing and VLAN facts by family and stored layer."""

from collections import defaultdict
from dataclasses import dataclass, replace
from ipaddress import IPv4Address
from json import dumps
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Final, Literal

from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.helpers import as_object, cidr
from pyvelo.config.bindings.interfaces_put import ROUTED, SWITCHED
from pyvelo.config.bindings.vlan_override_rows import fixed_ips, read_own
from pyvelo.config.compiler.changes import LossReport
from pyvelo.config.compiler.envelopes import Module
from pyvelo.config.compiler.graph import Composition, Graph, Locator, Observations
from pyvelo.config.compiler.keys import (
    Entity,
    External,
    Facet,
    Field,
    Layer,
    Member,
    Path,
    Slot,
    Subject,
)
from pyvelo.config.compiler.loss_contract import Cascades, LossFeature
from pyvelo.config.compiler.resolver_view import ResolverView
from pyvelo.config.compiler.source import SourceDoc, parse_source
from pyvelo.config.compiler.values import Absent, Fact, Inconsistent, Known, Unknown
from pyvelo.core.identity import EdgeIdentity, ResolutionError, SegmentId
from pyvelo.core.json import Json, dig, is_dict, is_list, whole
from pyvelo.wire.families import FAMILIES, block_key, ports

type PortKind = Literal["switched", "routed"]
_PORTS: Final[tuple[tuple[PortKind, tuple[str, ...]], ...]] = (
    ("switched", SWITCHED),
    ("routed", ROUTED),
)


def _address(row: dict[str, Json]) -> Fact:
    ip, prefix = row.get("cidrIp"), whole(row.get("cidrPrefix"))
    if isinstance(ip, str) and prefix is not None:
        try:
            return Known(cidr(ip, prefix))
        except ValueError:
            return Unknown("invalid address")
    return Unknown("no local address")


def _port_fields(row: dict[str, Json], kind: PortKind) -> dict[Field, Fact]:
    fields: dict[Field, Fact] = {}
    disabled = row.get("disabled")
    if isinstance(disabled, bool):
        fields[Field("disabled")] = Known(disabled)
    if kind == "switched":
        mode = row.get("portMode", row.get("type"))
        ids = row.get("vlanIds")
        if is_list(ids):
            tags = tuple(i for i in ids if type(i) is int)
            if len(tags) == len(ids):
                fields[Field("vlan_ids")] = Known(tags or "all")
    else:
        addressing = as_object(row.get("addressing"))
        mode = addressing.get("type")
        if "cidrIp" in addressing:
            fields[Field("address")] = _address(addressing)
        gateway = addressing.get("gateway")
        if isinstance(gateway, str):
            try:
                fields[Field("gateway")] = Known(str(IPv4Address(gateway)))
            except ValueError:
                fields[Field("gateway")] = Unknown("invalid gateway")
    fields[Field("mode")] = (
        Known(mode) if isinstance(mode, str) else Unknown("unknown mode")
    )
    return fields


@dataclass(slots=True)
class LanReader:
    """Decode only the supported, non-secret parts of each row."""

    observations: Observations
    view: ResolverView
    owner: External
    layer: Layer
    module: Module

    def _record(self, path: Path, facet: Facet, value: Fact, at: Locator) -> None:
        unit = self.module.unit
        evidence = self.observations.witness(
            self.module.coverage, unit.module_id, ("data", *at), unit
        )
        slot = Slot(self.owner, self.layer, path, facet)
        if slot in self.observations.facts:
            value = Unknown("duplicate row")
        self.observations.record(slot, value, evidence)

    def _port(
        self,
        row: dict[str, Json],
        kind: PortKind,
        path: Path,
        at: Locator,
    ) -> None:
        self._record(path, Facet.MEMBER, Known(kind), at)
        selector = row.get("override", False)
        self._record(
            path,
            Facet.SELECTOR,
            Known(selector)
            if isinstance(selector, bool)
            else Unknown("invalid selector"),
            at,
        )
        for key, value in _port_fields(row, kind).items():
            self._record((*path, key), Facet.VALUE, value, at)

    def _ports(self, data: dict[str, Json], prefix: Path, at: Locator) -> None:
        base = (*prefix, Field("ports"))
        for kind, location in _PORTS:
            rows = dig(data, *location)
            if rows is None:
                continue
            if not is_list(rows):
                self._record(
                    base, Facet.MEMBER, Unknown("invalid ports"), (*at, *location)
                )
                continue
            for index, row in enumerate(rows):
                name = dig(row, "name")
                here = (*at, *location, index)
                if not isinstance(name, str) or not is_dict(row):
                    self._record(base, Facet.MEMBER, Unknown("unknown port"), here)
                    continue
                path = (*base, Member(name))
                self._port(row, kind, path, here)
                children = row.get("subinterfaces", [])
                if is_list(children):
                    for i, child in enumerate(children):
                        number = whole(dig(child, "subinterfaceId"))
                        if number is not None and is_dict(child):
                            self._port(
                                child,
                                "routed",
                                (*path, Field("subinterfaces"), Member(str(number))),
                                (*here, "subinterfaces", i),
                            )

    def _vlans(self, data: dict[str, Json]) -> None:
        rows = dig(data, "lan", "networks")
        prefix = (Field("vlans"),)
        if not is_list(rows):
            self._record(
                prefix, Facet.MEMBER, Unknown("missing VLAN rows"), ("lan", "networks")
            )
            return
        for index, row in enumerate(rows):
            at = ("lan", "networks", index)
            number = whole(dig(row, "segmentId"))
            tag = whole(dig(row, "vlanId"))
            if number is None or tag is None or not is_dict(row):
                self._record(prefix, Facet.MEMBER, Unknown("invalid VLAN"), at)
                continue
            try:
                segment = self.view.segments.lookup_key(SegmentId(number))
            except ResolutionError:
                self._record(prefix, Facet.MEMBER, Unknown("unknown segment"), at)
                continue
            path = (*prefix, Member(str(segment.logical_id)), Member(str(tag)))
            self._record(path, Facet.MEMBER, Known(tag), at)
            self._record((*path, Field("address")), Facet.VALUE, _address(row), at)
            self._binding(row, path, at)

    def _binding(self, row: dict[str, Json], path: Path, at: Locator) -> None:
        flag = row.get("override", False)
        self._record(
            path,
            Facet.SELECTOR,
            Known(flag) if isinstance(flag, bool) else Unknown("invalid selector"),
            at,
        )
        if self.layer == Layer.PROFILE:
            bound = row.get("bindEdgeAddress")
            mode: Fact = Unknown("unread addressing mode")
            if bound is False and row.get("cidrIp") is None:
                mode = Known("per_edge")
            elif bound is True and isinstance(_address(row), Known):
                mode = Known("shared")
            self._record((*path, Field("mode")), Facet.VALUE, mode, at)
            return
        fixed = fixed_ips("VLAN", row)
        if isinstance(fixed, Unrepresentable) or fixed:
            self._record(
                (*path, Field("mode")),
                Facet.VALUE,
                Unknown("unsupported reservations"),
                at,
            )
            return
        own = read_own("VLAN", row, fixed)
        if isinstance(own, Unrepresentable):
            self._record(
                (*path, Field("pool")), Facet.VALUE, Unknown("unread pool"), at
            )
        elif own.pool:
            pool = own.pool
            self._record(
                (*path, Field("pool")),
                Facet.VALUE,
                Known((pool.start, pool.size, pool.reserved)),
                at,
            )

    def read(self) -> None:
        """Keep model blocks distinct and record each local row by its identity."""
        data = as_object(self.module.row.get("data"))
        self._vlans(data)
        if self.layer == Layer.LOCAL:
            self._ports(data, (), ())
        else:
            for family, block in as_object(data.get("models")).items():
                prefix = (Field("models"), Member(family))
                self._record(
                    prefix,
                    Facet.MEMBER,
                    Known(value=True)
                    if is_dict(block)
                    else Unknown("unsupported model"),
                    ("models", family),
                )
                self._ports(as_object(block), prefix, ("models", family))


type _Rows = dict[Path, dict[Field | Facet, Slot]]


def _ports_by_path(slots: frozenset[Slot], prefix: Path) -> _Rows:
    rows: _Rows = defaultdict(dict)
    for slot in slots:
        if slot.path[: len(prefix)] != prefix:
            continue
        path = slot.path[len(prefix) :]
        if path[:1] != (Field("ports"),) or not path:
            continue
        if slot.facet == Facet.VALUE and isinstance(path[-1], Field):
            rows[path[:-1]][path[-1]] = slot
        else:
            rows[path][slot.facet] = slot
    return rows


def _selected_fields(
    ctx: Composition,
    selected: dict[Field | Facet, Slot],
    local: dict[Field | Facet, Slot],
) -> dict[Field | Facet, Slot]:
    fields = dict(selected)
    if selected is not local and ctx.graph.facts[selected[Facet.MEMBER]] == Known(
        "routed"
    ):
        for key in (Field("address"), Field("gateway")):
            if key in local:
                fields[key] = local[key]
    return fields


def _select_port(
    ctx: Composition,
    path: Path,
    local: dict[Field | Facet, Slot],
    parent: dict[Field | Facet, Slot],
    model: Slot,
) -> None:
    slot = Slot(ctx.edge, Layer.EFFECTIVE, path, Facet.MEMBER)
    facts = ctx.graph.facts
    if Facet.MEMBER not in local and Facet.MEMBER not in parent:
        return
    inputs = (
        Slot(ctx.edge, Layer.LOCAL, (Field("family"),), Facet.VALUE),
        model,
        *(
            x
            for x in (
                local.get(Facet.MEMBER),
                local.get(Facet.SELECTOR),
                parent.get(Facet.MEMBER),
            )
            if x is not None
        ),
    )
    if Field("subinterfaces") in path:
        parent_port = replace(slot, path=path[:2])
        if ctx.outputs.facts.get(parent_port) != Known("routed"):
            return
        inputs = (*inputs, parent_port)
    switched = Facet.MEMBER in local and facts[local[Facet.MEMBER]] == Known("switched")
    override = (
        facts[local[Facet.SELECTOR]] if Facet.SELECTOR in local else Known(value=False)
    )
    if not switched and not isinstance(override, Known):
        ctx.derive(slot, Unknown("unknown selector"), "unknown", inputs)
        return
    if (
        not switched
        and override == Known(value=True)
        and Facet.MEMBER in parent
        and facts[parent[Facet.MEMBER]] == Known("switched")
    ):
        ctx.derive(slot, Unknown("switched and routed collision"), "unknown", inputs)
        return
    selected = local if switched or override == Known(value=True) else parent
    if Facet.MEMBER not in selected:
        ctx.derive(slot, Unknown("missing port"), "unknown", inputs)
        return
    ctx.derive(
        slot,
        facts[selected[Facet.MEMBER]],
        "presence" if switched else "selector",
        inputs,
    )
    fields = _selected_fields(ctx, selected, local)
    for key, source in fields.items():
        if isinstance(key, Field):
            ctx.derive(
                Slot(ctx.edge, Layer.EFFECTIVE, (*path, key), Facet.VALUE),
                facts[source],
                "selector",
                (*inputs, source),
            )


def project_lan(ctx: Composition) -> None:
    """VLAN rows come from the edge. Port policy comes from the matching family."""
    for source in ctx.local:
        if source.path[:1] == (Field("vlans"),):
            ctx.derive(
                replace(source, layer=Layer.EFFECTIVE),
                ctx.graph.facts[source],
                "local",
                (source,),
            )
    edge = ctx.edge
    family_fact = ctx.graph.facts.get(
        Slot(edge, Layer.LOCAL, (Field("family"),), Facet.VALUE)
    )
    family = (
        family_fact.value
        if isinstance(family_fact, Known) and isinstance(family_fact.value, str)
        else None
    )
    families = {
        s.path[1].key
        for s in ctx.inherited
        if len(s.path) > 1
        and s.path[0] == Field("models")
        and isinstance(s.path[1], Member)
    }
    if (
        isinstance(edge, External)
        and isinstance(edge.resolver_identity, EdgeIdentity)
        and edge.resolver_identity.model_number
    ):
        family = block_key(edge.resolver_identity.model_number, families)
    elif family:
        family = block_key(family, families)
    if not family or family not in families or family not in FAMILIES:
        ctx.derive(
            Slot(edge, Layer.EFFECTIVE, (Field("ports"),), Facet.MEMBER),
            Unknown("unknown family"),
            "unknown",
            (),
        )
        return
    prefix = (Field("models"), Member(family))
    family_slot = Slot(ctx.profile, Layer.PROFILE, prefix, Facet.MEMBER)
    local = _ports_by_path(ctx.local, ())
    inherited = _ports_by_path(ctx.inherited, prefix)
    devices = {port.name for port in ports(family)}
    for path in sorted(local.keys() | inherited.keys(), key=len):
        if (
            len(path) <= 1
            or not isinstance(path[1], Member)
            or path[1].key not in devices
        ):
            ctx.derive(
                Slot(edge, Layer.EFFECTIVE, path, Facet.MEMBER),
                Unknown("unknown port"),
                "unknown",
                (family_slot,),
            )
            continue
        _select_port(
            ctx, path, local.get(path, {}), inherited.get(path, {}), family_slot
        )


def local_value(slot: Slot) -> bool:
    """Identify independently authored bindings, excluding effective mirrors."""
    return (
        slot.layer == Layer.LOCAL
        and slot.facet == Facet.VALUE
        and slot.path[:1] == (Field("vlans"),)
        and slot.path[-1] in (Field("address"), Field("pool"))
    )


def _valid_row(row: Slot) -> bool:
    return not row.path[2:]


def removed_vlans(before: Graph, after: Graph) -> tuple[set[Slot], set[Slot]]:
    """Profile rows projected to disappear in the candidate graph."""
    removed: set[Slot] = set()
    unknown: set[Slot] = set()
    for s, v in before.facts.items():
        if (
            s.layer != Layer.PROFILE
            or s.path[:1] != (Field("vlans"),)
            or s.facet != Facet.MEMBER
        ):
            continue
        new = after.facts.get(s)
        if v == new:
            continue
        if isinstance(v, (Unknown, Inconsistent)) or isinstance(
            new, (Unknown, Inconsistent)
        ):
            unknown.add(s)
        elif isinstance(v, Known) and (new is None or isinstance(new, Absent)):
            removed.add(s)
            if (
                not isinstance(s.owner, Entity)
                or not _valid_row(s)
                or not isinstance(s.path[-1], Member)
            ):
                unknown.add(s)
    return removed, unknown


def vlan_cascades(
    before: Graph, removed: set[Slot]
) -> tuple[dict[Slot, Slot], set[Slot], set[Slot]]:
    """Identify which profile removal would erase each old edge binding."""
    losses: dict[Slot, Slot] = {}
    unread: set[Slot] = set()
    mirrors: set[Slot] = set()
    owners = {s.owner for s in removed}
    for slot in before.facts:
        if not owners or slot.layer != Layer.LOCAL:
            continue
        assignment = Slot(slot.owner, Layer.LOCAL, (Field("profile"),), Facet.REFERENCE)
        parent = before.facts.get(assignment)
        if not isinstance(parent, Known) or not isinstance(
            parent.value, (Entity, External)
        ):
            unread.add(assignment)
            continue
        if parent.value not in owners:
            continue
        stored = Slot(slot.owner, Layer.LOCAL, (), Facet.MEMBER)
        if before.facts.get(stored) != Known(value=True):
            unread.add(stored)
        if slot.path[:1] == (Field("vlans"),):
            row = Slot(parent.value, Layer.PROFILE, slot.path[:-1], Facet.MEMBER)
            if isinstance(before.facts[slot], (Unknown, Inconsistent)):
                unread.add(slot)
            if row in removed and _check_loss(before, slot, row, unread, mirrors):
                losses[slot] = row
    return losses, unread, mirrors


def _check_loss(
    before: Graph,
    slot: Slot,
    row: Slot,
    unread: set[Slot],
    mirrors: set[Slot],
) -> bool:
    if not local_value(slot):
        return False
    selector = replace(slot, path=row.path, facet=Facet.SELECTOR)
    if before.facts.get(selector, Known(value=False)) != Known(value=False):
        unread.add(selector)
    mode = replace(row, path=(*row.path, Field("mode")), facet=Facet.VALUE)
    if before.facts.get(mode) == Known("shared"):
        parent = replace(slot, owner=row.owner, layer=row.layer)
        if (
            slot.path[-1] != Field("address")
            or before.facts.get(parent) != before.facts[slot]
        ):
            unread.add(slot)
        else:
            mirrors.add(slot)
        return False
    if mode in before.facts and before.facts[mode] != Known("per_edge"):
        unread.add(mode)
    return True


def _analyze(before: Graph, after: Graph) -> Cascades:
    removed, uncertain = removed_vlans(before, after)
    causes, unread, mirrors = vlan_cascades(before, removed)
    return Cascades(
        frozenset(removed),
        MappingProxyType(causes),
        frozenset(mirrors),
        frozenset(unread | uncertain),
    )


def _render(report: LossReport) -> tuple[SourceDoc, ...]:
    groups: dict[Subject, dict[str, dict[str, dict[str, str]]]] = defaultdict(dict)
    for loss in report.missing:
        match loss.path:
            case (Field("vlans"), Member(key), Field(symbol)):
                groups[loss.subject].setdefault(key, {})[symbol] = {"state": "clear"}
            case _:
                continue
    sources: list[SourceDoc] = []
    for owner, vlans in groups.items():
        key = (
            owner.key.alias
            if isinstance(owner, Entity)
            else f"external-{report.selectors.index(owner) + 1}"
        )
        document = {
            "version": 2,
            "kind": "Edge",
            "key": key,
            "part": "retirement",
            "spec": {"vlans": vlans},
        }
        (source,) = parse_source(PurePosixPath(f"{key}.yaml"), dumps(document))
        sources.append(source)
    return tuple(sources)


LOSSES: Final = LossFeature(_analyze, local_value, _valid_row, _render)
