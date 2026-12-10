import itertools
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, cast

from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.families import (
    FAMILIES,
    Port,
    block_key,
    ports,
)
from pyvelo.client.models.configuration.profile_segments import segment_template
from pyvelo.engine import layers
from pyvelo.engine.annotations import LayerFlag, UsedOnlyWhen
from pyvelo.engine.configuration import running_sets
from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.normalize import default_of, is_owned, strip_owned
from pyvelo.engine.paths import AtStep
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    field_place,
    item_place,
    object_children,
    root_place,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    Scalar,
    Union,
    schema_of,
    section_flag,
)
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.segments import template_entry
from pyvelo.engine.validate import Sets, provided
from segment_helpers import firewall_entry, qos_entry
from ui_bases import ui_module

from .chooser import Chooser, chance
from .generate import Gen, Members, generate, spelling, with_members

MODULE: Final = "deviceSettings"
DS: Final = schema_of(MODULE_ROOTS[MODULE])
LAYERS: Final[tuple[Layer, ...]] = ("edge", "profile")
NSD_LISTS: Final = ("nsd", "nsdV6")
DNS_SLOTS: Final = ("primaryProvider", "backupProvider", "privateProviders")
EDITABLE: Final = ("cost", "preferred", "advertise")
_GE: Final = ("routedInterfaces", "[]", "|RoutedInterfaceGe")
EDGE_DIRECT: Final = "deviceSettings:edgeDirectNvs:provider"
ZERO: Final = ("0.0.0.0", "32")
_LAG: Final = ("routedInterfaces", "[]", "|RoutedInterfaceLag", "slaveInterfaces", "[]")
SOURCES: Final = frozenset({"interface", "loopback", "source_interface"})

type Raw = dict[str, Any]
type Steps = tuple[str | int, ...]

EDGE_BASES: Final = ("edge6X0", "virtual", "edge7105g")


def _kind(name: object) -> str:
    return str(name).rstrip("0123456789")


ADDRESSING: Final = ("DHCP", "STATIC", "PPPOE")


def allowed_addressing(
    name: str, subinterface_type: str | None = None
) -> tuple[str, ...]:
    if subinterface_type == "SECONDARY_IP":
        return ("STATIC",)
    if subinterface_type is not None:
        return ("DHCP", "STATIC")
    kind = _kind(name)
    if kind == "LAG":
        return ("DHCP", "STATIC")
    return ("DHCP",) if kind == "CELL" else ADDRESSING


PORT_KINDS: Final = ("GE", "SFP")


def static_addressing(number: int) -> Raw:
    return {
        "type": "STATIC",
        "cidrIp": f"10.{number // 250 % 250}.{number % 250}.2",
        "cidrPrefix": 24,
        "netmask": "255.255.255.0",
        "gateway": None,
    }


def _members_kept(lag: Raw, rows: dict[object, Raw], held: set[object]) -> list[Json]:
    kept: list[Json] = []
    for member in lag["slaveInterfaces"]:
        row = rows.get(member.get("name")) if is_dict(member) else None
        if (
            row is None
            or row.get("disabled") is True
            or _kind(row.get("name")) not in PORT_KINDS
            or row.get("name") in held
        ):
            continue
        kept.append(member)
        held.add(row.get("name"))
    return kept


def shaped_lags(rows: list[Raw], *, override: bool) -> list[Raw]:
    by_name: dict[object, Raw] = {r.get("name"): r for r in rows}
    held: set[object] = set()
    for lag in rows:
        if _kind(lag.get("name")) != "LAG" or not is_list(lag.get("slaveInterfaces")):
            continue
        if lag.get("disabled") is True:
            lag["slaveInterfaces"] = []
            continue
        lag["slaveInterfaces"] = _members_kept(lag, by_name, held)
    for row in rows:
        if row.get("name") not in held:
            row.pop("slave", None)
            continue
        for key in ("addressing", "subinterfaces"):
            row.pop(key, None)
        row["slave"] = True
        if override:
            row["override"] = True
    return rows


def _addressed_as(row: Raw, allowed: tuple[str, ...], numbers: Iterator[int]) -> None:
    if _addressing_of(row) in allowed:
        return
    if "DHCP" in allowed:
        row.pop("addressing", None)
    else:
        row["addressing"] = static_addressing(next(numbers))


def _dict_rows(rows: Json) -> list[Raw] | None:
    return [r for r in rows if is_dict(r)] if is_list(rows) else None


def _model_lists(value: Raw) -> list[list[Raw]]:
    models = value.get("models")
    held = [
        _dict_rows(b.get("routedInterfaces"))
        for b in (models if is_dict(models) else {}).values()
        if is_dict(b)
    ]
    return [rows for rows in held if rows is not None]


def _routed_lists(value: Raw) -> list[list[Raw]]:
    top = _dict_rows(value.get("routedInterfaces"))
    return [*([] if top is None else [top]), *_model_lists(value)]


def populated_lags(value: Raw) -> list[Raw]:
    return [
        row
        for rows in _routed_lists(value)
        for row in rows
        if _kind(row.get("name")) == "LAG"
        and row.get("slaveInterfaces")
        and row.get("disabled") is not True
    ]


def _addressing_of(row: Raw) -> object:
    held = row.get("addressing")
    return held.get("type", "DHCP") if is_dict(held) else "DHCP"


def _addressing_breaks(row: Raw) -> int:
    name = str(row.get("name"))
    count = int(_addressing_of(row) not in allowed_addressing(name))
    subs = row.get("subinterfaces")
    for sub in (s for s in (subs if is_list(subs) else []) if is_dict(s)):
        kind = sub.get("subinterfaceType")
        allowed = allowed_addressing(name, kind if isinstance(kind, str) else None)
        count += _addressing_of(sub) not in allowed
    return count


def addressing_breaks(value: Json) -> int:
    if not is_dict(value):
        return 0
    return sum(
        _addressing_breaks(r)
        for rows in _routed_lists(cast("Raw", value))
        for r in rows
    )


def free_ports(rows: list[Json]) -> list[str]:
    held = cast("list[Raw]", [r for r in rows if is_dict(r)])
    taken = {
        name
        for r in held
        if _kind(r.get("name")) == "LAG"
        for m in r.get("slaveInterfaces") or []
        if is_dict(m) and isinstance(name := m.get("name"), str)
    }
    return [
        name
        for r in held
        if isinstance(name := r.get("name"), str)
        and _kind(name) in PORT_KINDS
        and r.get("disabled") is not True
        and name not in taken
    ]


def _wired_overridden(value: Raw) -> None:
    lan = value.get("lan")
    wired = lan.get("interfaces") if is_dict(lan) else None
    for row in wired if is_list(wired) else []:
        if is_dict(row):
            row["override"] = True


NTP_PAIR: Final[dict[str, Json]] = {
    "ntp": {"enabled": False, "servers": []},
    "ntpServer": {"enabled": False, "authentication": "NONE", "keys": []},
}


def ntp_paired(value: Json, was: Json = None, profile: Value = ABSENT) -> Json:
    if not is_dict(value) or sum(key in value for key in NTP_PAIR) != 1:
        return value
    if is_dict(was) and any(key in was and key not in value for key in NTP_PAIR):
        return {k: v for k, v in value.items() if k not in NTP_PAIR}
    theirs = profile if is_dict(profile) else {}
    return {
        **value,
        **{
            key: copy_json(theirs.get(key, fallback))
            for key, fallback in NTP_PAIR.items()
            if key not in value
        },
    }


def members_shaped(value: Json, was: Json = None) -> Json:
    value = ntp_paired(value, was)
    if not is_dict(value) or not (
        "routedInterfaces" in value or "models" in value or "lan" in value
    ):
        return value
    found = cast("Raw", copy_json(value))
    top = _dict_rows(found.get("routedInterfaces"))
    if top is not None:
        shaped_lags(top, override=True)
    for rows in _model_lists(found):
        shaped_lags(rows, override=False)
    _wired_overridden(found)
    return found


def ui_shaped(root: Object, value: Json, layer: Layer) -> Json:
    if root.cls is not DS.cls or not is_dict(value):
        return value
    found = cast("Raw", copy_json(value))
    numbers = itertools.count(1)
    for rows in _routed_lists(found):
        for row in rows:
            name = str(row.get("name"))
            _addressed_as(row, allowed_addressing(name), numbers)
            subs = row.get("subinterfaces")
            for sub in (s for s in (subs if is_list(subs) else []) if is_dict(s)):
                kind = sub.get("subinterfaceType")
                kind = kind if isinstance(kind, str) else None
                _addressed_as(sub, allowed_addressing(name, kind), numbers)
        shaped_lags(rows, override=layer == "edge")
    if layer == "edge":
        _wired_overridden(found)
    else:
        _ntp_source_auto(found)
    return found


def _ntp_source_auto(value: Raw) -> None:
    ntp = value.get("ntp")
    if is_dict(ntp) and ntp.get("sourceInterface") not in (None, ""):
        ntp["sourceInterface"] = ""


def ds_base(layer: Layer, family: str, rng: Chooser, share: float) -> Raw | None:
    if not chance(rng, share):
        return None
    chosen = family if family in EDGE_BASES else "edge6X0"
    held = ui_module(MODULE, layer=layer, family=cast("Any", chosen))
    return cast("Raw", own_layer(DS, held, layer))


def _is_variant(prefix: tuple[str, ...], wanted: str, item: Json) -> bool:
    node = node_at(*prefix)
    if not isinstance(node, Union):
        return True
    chosen = _variant(node, item)
    return isinstance(chosen, Object) and chosen.cls.__name__ == wanted[1:]


def _base_at(value: Json, steps: tuple[str, ...]) -> Raw | None:
    for index, step in enumerate(steps):
        if step.startswith("|"):
            continue
        if step == "[]":
            if not is_list(value):
                return None
            after = steps[index + 1] if index + 1 < len(steps) else ""
            found = [
                i
                for i in value
                if is_dict(i)
                and (
                    not after.startswith("|")
                    or _is_variant(steps[: index + 1], after, i)
                )
            ]
            if not found:
                return None
            value = found[0]
        else:
            if not is_dict(value) or step not in value:
                return None
            value = value[step]
    return cast("Raw", copy_json(value)) if is_dict(value) else None


def _stub_only(value: Json) -> bool:
    if not is_dict(value) or not value:
        return False
    return all(key == "ref" or _stub_only(item) for key, item in value.items())


def _base_entry(base: Raw, descriptor: Raw) -> Raw:
    entries = cast("list[Raw]", base["segments"])
    wanted = descriptor["segmentId"] == 0
    found = next(
        (e for e in entries if (e["segment"]["segmentId"] == 0) == wanted), entries[0]
    )
    entry = copy_json(found)
    entry["segment"] = copy_json(descriptor)
    if descriptor["segmentId"] != 0:
        for key in [k for k, v in entry.items() if _stub_only(v)]:
            del entry[key]
    return entry


def _child(node: Node, step: str) -> Node:
    if step == "[]":
        assert isinstance(node, List | Map)
        return node.item if isinstance(node, List) else node.value
    if step.startswith("|"):
        assert isinstance(node, Union)
        return next(
            v
            for v in node.variants
            if isinstance(v, Object) and v.cls.__name__ == step[1:]
        )
    assert isinstance(node, Object)
    return node.by_wire_or_key[step].node


def node_at(*steps: str) -> Node:
    node: Node = DS
    for step in steps:
        node = _child(node, step)
    return node


def _some[T](rng: Chooser, items: list[T], most: int | None = None) -> list[T]:
    pool = list(items)
    size = rng.randrange(0, (len(pool) if most is None else min(most, len(pool))) + 1)
    return [pool.pop(rng.randrange(len(pool))) for _ in range(size)]


type Area = int | str

_AREAS: Final[list[Area]] = [*range(40), *(f"0.0.{n}.{n}" for n in range(1, 21))]


def _bfd_on_global(row: Raw) -> Raw:
    ospf = row.get("ospf")
    if is_dict(ospf) and row.get("segmentId", -1) not in (0, -1):
        ospf["enableBfd"] = False
    return row


@dataclass(frozen=True, slots=True)
class _Plan:
    segments: tuple[Raw, ...]
    areas: dict[int, list[Area]]
    areas_v6: dict[int, list[Area]]
    vlans: dict[int, int]


def _numbers(held: Json) -> list[Area]:
    return [
        found
        for a in (held if is_list(held) else [])
        if is_dict(a) and isinstance(found := a.get("id"), int | str)
    ]


def _planned(profile: Raw) -> bool:
    segments = profile.get("segments")
    lan = profile.get("lan")
    networks = lan.get("networks", []) if is_dict(lan) else None
    if not is_list(segments) or not is_list(networks):
        return False
    numbers = [entry_segment(e) for e in segments]
    return (
        0 in numbers
        and None not in numbers
        and len(set(numbers)) == len(numbers)
        and all(
            is_dict(n)
            and type(n.get("vlanId")) is int
            and n.get("segmentId", 0) in numbers
            for n in networks
        )
    )


def _block_names(profile: Raw, family: str) -> frozenset[object] | None:
    models = profile.get("models")
    block = models.get(block_key(family)) if is_dict(models) else None
    if not is_dict(block):
        return None
    lan = block.get("lan")
    rows = [
        *(found if is_list(found := block.get("routedInterfaces")) else []),
        *(found if is_dict(lan) and is_list(found := lan.get("interfaces")) else []),
    ]
    return frozenset(r.get("name") for r in rows if is_dict(r))


def _plan_of(profile: Raw) -> _Plan:
    segments = cast("list[Raw]", profile["segments"])
    areas: dict[int, list[Area]] = {}
    areas_v6: dict[int, list[Area]] = {}
    for entry in segments:
        number = cast("int", cast("Raw", entry["segment"])["segmentId"])
        ospf = entry.get("ospf")
        v6 = ospf.get("v6Detail") if is_dict(ospf) else None
        areas[number] = _numbers(ospf.get("areas") if is_dict(ospf) else None)
        areas_v6[number] = _numbers(v6.get("areas") if is_dict(v6) else None)
    lan = cast("Raw", profile["lan"])
    networks = cast("list[Raw]", lan.get("networks", []))
    vlans = {
        cast("int", n["vlanId"]): cast("int", n.get("segmentId", 0)) for n in networks
    }
    descriptors = tuple(cast("Raw", e["segment"]) for e in segments)
    return _Plan(descriptors, areas, areas_v6, vlans)


def segment_descriptors(rng: Chooser, count: int) -> tuple[Raw, ...]:
    numbers = _some(rng, list(range(1, 16)))[:count]
    while len(numbers) < count:
        numbers.append(max([0, *numbers]) + 1)
    found: list[Raw] = [{"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}]
    found.extend(
        {"segmentId": n, "name": f"Segment {n}", "type": "REGULAR"} for n in numbers
    )
    return tuple(found)


def _base_descriptors(rng: Chooser, count: int, base: Raw) -> tuple[Raw, ...]:
    held = [cast("Raw", e["segment"]) for e in cast("list[Raw]", base["segments"])]
    pool = held[1:]
    chosen = [pool.pop(rng.randrange(len(pool))) for _ in range(min(count, len(pool)))]
    taken = {cast("int", d["segmentId"]) for d in held}
    while len(chosen) < count:
        number = max(taken) + 1
        taken.add(number)
        chosen.append(
            {"segmentId": number, "name": f"Segment {number}", "type": "REGULAR"}
        )
    chosen.sort(key=lambda d: cast("int", d["segmentId"]))
    return (copy_json(held[0]), *chosen)


def _new_plan(rng: Chooser, count: int, base: Raw | None = None) -> _Plan:
    segments = (
        segment_descriptors(rng, count)
        if base is None
        else _base_descriptors(rng, count, base)
    )
    areas: dict[int, list[Area]] = {}
    areas_v6: dict[int, list[Area]] = {}
    vlans: dict[int, int] = {}
    if base is not None:
        for network in cast("list[Raw]", cast("Raw", base["lan"]).get("networks", [])):
            vlans[cast("int", network["vlanId"])] = 0
    free = [v for v in range(1, 4095) if v not in vlans]
    for descriptor in segments:
        number = cast("int", descriptor["segmentId"])
        areas[number] = _some(rng, _AREAS, 3) if chance(rng, 0.5) else []
        areas_v6[number] = _some(rng, _AREAS, 2) if chance(rng, 0.2) else []
        for _ in range(rng.randrange(0, 4)):
            vlans[free.pop(rng.randrange(len(free)))] = number
    return _Plan(segments, areas, areas_v6, vlans)


@dataclass
class _Build:
    rng: Chooser
    layer: Layer
    family: str
    plan: _Plan
    base: Raw | None = None
    named: frozenset[object] | None = None
    gen: Gen = field(init=False)
    serial: int = 0
    ids: set[str] = field(default_factory=set[str])
    rows: dict[str, Raw] = field(default_factory=dict[str, Raw])

    def __post_init__(self) -> None:
        self.gen = Gen(self.rng, 4, extras=False, scope=Scope(self.layer, MODULE))
        if self.base is None:
            return
        block = cast("Raw", self.base.get("models", {})).get(block_key(self.family), {})
        held = [
            *cast("list[Raw]", self.base.get("routedInterfaces") or []),
            *cast("list[Raw]", block.get("routedInterfaces") or []),
            *cast("list[Raw]", (block.get("lan") or {}).get("interfaces") or []),
        ]
        self.rows = {cast("str", r["name"]): r for r in held}

    def fill(self, *steps: str) -> Raw:
        found = None if self.base is None else _base_at(self.base, steps)
        if found is None:
            found = self.gen.value(node_at(*steps), 1)
        assert is_dict(found)
        return found

    def next(self) -> int:
        self.serial += 1
        return self.serial

    def uuid(self) -> str:
        found = self.rng.randrange(2**128)
        while str(uuid.UUID(int=found)) in self.ids:
            found = (found + 1) % 2**128
        self.ids.add(str(uuid.UUID(int=found)))
        return str(uuid.UUID(int=found))

    def segment_of(self, number: int) -> int:
        return 0 if number == -1 else number

    def document(self) -> Raw:
        doc = self.fill()
        doc["segments"] = [self.segment(d) for d in self.plan.segments]
        doc["lan"] = self.lan()
        if self.layer == "profile":
            held = cast("Raw", copy_json((self.base or {}).get("models", {})))
            doc["models"] = {**held, block_key(self.family): self.block()}
            if chance(self.rng, 0.5):
                doc["fips"] = {"enabled": chance(self.rng, 0.3)}
            if chance(self.rng, 0.5):
                seconds = self.rng.choice([60, 600, 3600])
                doc["lldp"] = {"lldpSummarySeconds": seconds}
            return doc
        doc["routedInterfaces"] = self.lag_members(
            [self.routed(p) for p in self.routed_ports()]
        )
        if chance(self.rng, 0.5):
            doc["loopbackInterfaces"] = self.loopbacks()
        if chance(self.rng, 0.3):
            doc["ha"] = self.fill("ha")
        if chance(self.rng, 0.2):
            doc["ntp"] = self.fill("ntp")
        if chance(self.rng, 0.2):
            doc["lan"]["managementTraffic"] = self.fill("lan", "managementTraffic")
        return doc

    def lag_members(self, rows: list[Raw]) -> list[Raw]:
        held = {
            m["name"]
            for r in rows
            if _kind(r["name"]) == "LAG"
            for m in r.get("slaveInterfaces") or []
        }
        free = [
            r
            for r in rows
            if _kind(r["name"]) in PORT_KINDS
            and r.get("disabled") is not True
            and r["name"] not in held
        ]
        for row in rows:
            if (
                _kind(row["name"]) != "LAG"
                or row.get("disabled") is True
                or not chance(self.rng, 0.3)
            ):
                continue
            taken = _some(self.rng, free, 2)
            free = [r for r in free if r not in taken]
            row["slaveInterfaces"] = [
                {**self.fill(*_LAG), "name": r["name"]} for r in taken
            ]
            held.update(r["name"] for r in taken)
        return shaped_lags(rows, override=True)

    def addressed(self, row: Raw, allowed: tuple[str, ...]) -> Raw:
        held = row.get("addressing")
        kind = held.get("type", "DHCP") if is_dict(held) else "DHCP"
        if kind in allowed and (allowed != ("STATIC",) or is_dict(held)):
            return row
        if self.rng.choice(allowed) == "DHCP":
            row.pop("addressing", None)
            return row
        row["addressing"] = static_addressing(self.next())
        return row

    def numbers(self) -> list[int]:
        return [cast("int", d["segmentId"]) for d in self.plan.segments]

    def held_ports(self, mode: str) -> list[Port]:
        return [
            p
            for p in ports(self.family)
            if p.mode == mode and (self.named is None or p.name in self.named)
        ]

    def routed_ports(self) -> list[Port]:
        return self.held_ports("ROUTED")

    def switched_ports(self) -> list[Port]:
        return self.held_ports("SWITCHED")

    def block(self) -> Raw:
        wired = [self.port(p) for p in self.switched_ports()]
        names = {r["name"] for r in wired}
        others = [
            copy_json(r)
            for r in self.rows.values()
            if r.get("type") == "wireless" and r["name"] not in names
        ]
        return {
            "lan": {"interfaces": [*wired, *others]},
            "routedInterfaces": [self.routed(p) for p in self.routed_ports()],
        }

    def lan(self) -> Raw:
        lan = self.fill("lan")
        lan["networks"] = [self.network(v, s) for v, s in self.plan.vlans.items()]
        if self.layer == "edge":
            lan["interfaces"] = [self.port(p) for p in self.switched_ports()]
        return lan

    def network(self, vlan: int, number: int) -> Raw:
        held = self.fill("lan", "networks", "[]")
        held.update({"vlanId": vlan, "segmentId": number, "interfaces": []})
        if chance(self.rng, 0.4):
            held["ospf"] = self.lan_ospf(number)
        return held

    def lan_ospf(self, number: int) -> Raw:
        ospf = self.fill("lan", "networks", "[]", "ospf")
        areas = self.plan.areas[number]
        ospf["enabled"] = bool(areas) and chance(self.rng, 0.7)
        if ospf["enabled"]:
            ospf["area"] = self.rng.choice(areas)
        return ospf

    def port(self, port: Port) -> Raw:
        row = self.rows.get(port.name)
        if row is not None and row.get("type") == "wired":
            held = copy_json(row)
            held.pop("untaggedVlan", None)
        else:
            held = self.fill("lan", "interfaces", "[]", "|LanWiredInterface")
        held.update({"name": port.name, "type": "wired"})
        if self.layer == "edge":
            held["override"] = True
        vlans = list(self.plan.vlans)
        if vlans and chance(self.rng, 0.6):
            held.update({"portMode": "access", "vlanIds": [self.rng.choice(vlans)]})
            return held
        chosen = _some(self.rng, vlans)
        held.update({"portMode": "trunk", "vlanIds": chosen})
        if chosen and chance(self.rng, 0.5):
            held["untaggedVlan"] = self.rng.choice(chosen)
        elif chance(self.rng, 0.5):
            held["untaggedVlan"] = "drop"
        return held

    def routed(self, port: Port) -> Raw:
        node = node_at("routedInterfaces", "[]")
        assert isinstance(node, Union)
        assert node.tag is not None
        order = list(range(len(node.variants)))
        held: Raw = {"name": port.name}
        if port.name in self.rows:
            held = copy_json(self.rows[port.name])
            order = []
        while order:
            index = order.pop(self.rng.randrange(len(order)))
            found = self.gen.value(node.variants[index], 1)
            assert is_dict(found)
            found["name"] = port.name
            if node.tag.read(found) == index:
                held = found
                break
        for key in ("slave", "slaveInterfaces"):
            if port.name not in self.rows:
                held.pop(key, None)
        self.addressed(held, allowed_addressing(port.name))
        number = self.rng.choice([-1, *self.numbers()])
        held["segmentId"] = number
        fields = node_fields(node, held)
        if "ospf" in fields and chance(self.rng, 0.6):
            held["ospf"] = self.interface_ospf(number, *_GE, "ospf")
        if "subinterfaces" in fields and chance(self.rng, 0.3):
            held["subinterfaces"] = [
                self.subinterface(n, number) for n in range(rng_count(self.rng))
            ]
        return _bfd_on_global(held)

    def interface_ospf(self, number: int, *steps: str) -> Raw:
        ospf = self.fill(*steps)
        held = self.plan.areas[self.segment_of(number)]
        ospf["enabled"] = bool(held) and chance(self.rng, 0.7)
        if ospf["enabled"]:
            area = self.rng.choice(held)
            ospf["area"] = area if chance(self.rng, 0.3) else [area]
        return ospf

    def subinterface(self, number: int, parent: int) -> Raw:
        held = self.fill(*_GE, "subinterfaces", "[]")
        segment = self.rng.choice(self.numbers())
        held.update({"subinterfaceId": number + 1, "segmentId": segment})
        if chance(self.rng, 0.5):
            held["subinterfaceType"] = "SUB_INTERFACE"
            if chance(self.rng, 0.5):
                held["ospf"] = self.interface_ospf(
                    segment, *_GE, "subinterfaces", "[]", "ospf"
                )
        else:
            held["subinterfaceType"] = "SECONDARY_IP"
            held["segmentId"] = max(parent, 0)
        self.addressed(held, allowed_addressing("", held["subinterfaceType"]))
        return _bfd_on_global(held)

    def loopbacks(self) -> Raw:
        found: Raw = {}
        two = _some(self.rng, self.numbers(), 2) or [0]
        for n in range(1, self.rng.randrange(1, 4) + 1):
            held = self.fill("loopbackInterfaces", "[]")
            number = self.rng.choice(two)
            held.update({"cidrIp": f"10.255.{n}.1", "segmentId": number})
            if chance(self.rng, 0.5):
                ospf = self.fill("loopbackInterfaces", "[]", "ospf")
                areas = self.plan.areas[number]
                ospf["enabled"] = bool(areas) and chance(self.rng, 0.7)
                ospf["area"] = [self.rng.choice(areas)] if ospf["enabled"] else []
                held["ospf"] = ospf
            if chance(self.rng, 0.3):
                held["v6Detail"] = {"cidrIp": f"2001:db8:ff::{n}"}
            found[f"LO{n}"] = held
        return found

    def segment(self, descriptor: Raw) -> Raw:
        number = cast("int", descriptor["segmentId"])
        if self.base is not None:
            entry = _base_entry(self.base, descriptor)
        else:
            entry = cast("Raw", template_entry(MODULE, descriptor))
            extra = self.fill("segments", "[]")
            entry.update({k: v for k, v in extra.items() if k != "segment"})
            entry["segment"] = copy_json(descriptor)
        if self.layer == "profile":
            entry["ospf"] = self.segment_ospf(cast("Raw", entry["ospf"]), number)
        else:
            entry.pop("ospf", None)
            entry["routes"] = self.routes()
            if chance(self.rng, 0.3):
                entry["syslog"] = self.syslog(number)
        if chance(self.rng, 0.6):
            entry["bgp"] = self.bgp(number)
        if chance(self.rng, 0.3):
            entry["netflow"] = self.netflow()
        if chance(self.rng, 0.3):
            entry["bfd"] = self.bfd()
        if self.layer == "profile" and chance(self.rng, 0.2):
            entry["hubInterconnect"] = {"enabled": False}
        if number == 0:
            self.global_sections(entry)
        return entry

    def syslog(self, number: int) -> Raw:
        held = cast("Raw", segment_template(MODULE)["syslog"])
        collector = self.fill("segments", "[]", "syslog", "collectors", "[]")
        collector.update(
            {"host": f"192.0.2.{100 + number}", "protocol": "UDP", "port": 514}
        )
        held["collectors"] = [collector]
        return held

    def global_sections(self, entry: Raw) -> None:
        for name in ("dns", "authentication", "multicast"):
            if chance(self.rng, 0.5):
                entry[name] = self.fill("segments", "[]", name)
        authentication = entry.get("authentication")
        if is_dict(authentication) and authentication.get("service") in (None, ""):
            authentication["service"] = self.uuid()

    def segment_ospf(self, ospf: Raw, number: int) -> Raw:
        areas, areas_v6 = self.plan.areas[number], self.plan.areas_v6[number]
        ospf["enabled"] = bool(areas)
        ospf["areas"] = [
            {"id": a, "name": f"Area {a}", "type": "normal"} for a in areas
        ]
        v6 = cast("Raw", ospf["v6Detail"])
        v6["enabled"] = bool(areas_v6)
        v6["areas"] = [
            {"id": a, "name": f"Area {a}", "type": "normal"} for a in areas_v6
        ]
        return ospf

    def routes(self) -> Raw:
        routes = self.fill("segments", "[]", "routes")
        probes = [self.probe(n) for n in range(self.rng.randrange(0, 3))]
        named = [cast("Json", p["logicalId"]) for p in probes]
        routes["icmpProbes"] = probes
        for name, v6 in (("static", False), ("staticV6", True)):
            routes[name] = [
                self.static(n, named, name, v6=v6)
                for n in range(self.rng.randrange(0, 3))
            ]
        for name, v6 in zip(NSD_LISTS, (False, True), strict=True):
            routes[name] = [
                self.nsd(n, name, v6=v6) for n in range(self.rng.randrange(0, 4))
            ]
        return routes

    def probe(self, n: int) -> Raw:
        held = self.fill("segments", "[]", "routes", "icmpProbes", "[]")
        held.update(
            {
                "name": f"Probe {n}",
                "logicalId": self.uuid(),
                "destinationIp": f"192.0.2.{n + 1}",
            }
        )
        return held

    def static(self, n: int, probes: list[Json], name: str, *, v6: bool) -> Raw:
        held = self.fill("segments", "[]", "routes", name, "[]")
        held.update(
            {
                "destination": f"2001:db8:{n + 1}::" if v6 else f"172.16.{n + 1}.0",
                "wanInterface": "",
                "icmpProbeLogicalId": self.rng.choice([None, *probes]),
            }
        )
        return held

    def nsd(self, n: int, name: str, *, v6: bool) -> Raw:
        via_edge = chance(self.rng, 0.5)
        kind = "|NsdEdgeRoute" if via_edge else "|NsdVcgRoute"
        held = self.fill("segments", "[]", "routes", name, "[]", kind)
        zero = not v6 and n == 0 and chance(self.rng, 0.2)
        cidr, prefix = (
            ZERO
            if zero
            else ((f"2001:db8:{n + 1}::", "48") if v6 else (f"10.{n + 1}.0.0", "16"))
        )
        held.update({"nsdLogicalId": self.uuid(), "cidrIp": cidr, "cidrPrefix": prefix})
        if via_edge:
            held.update({"nsdType": "nvsViaEdgeService", "gateway": "PRIMARY"})
        else:
            held.update({"nsdType": "dataCenter", "gatewayLogicalId": self.uuid()})
        if zero:
            held["advertise"] = False
        return held

    def bgp(self, number: int) -> Raw:
        bgp = self.fill("segments", "[]", "bgp")
        filters = [self.bgp_filter(n, number) for n in range(self.rng.randrange(0, 4))]
        bgp["filters"] = [f for f, _ in filters]
        keepalive = self.rng.choice([10, 30, 60])
        bgp.update({"keepalive": str(keepalive), "holdtime": str(keepalive * 3)})
        if chance(self.rng, 0.5):
            bgp["ASN"] = str(64512 + number)
        by_family = {
            family: [
                cast("str", f["id"]) for f, kind in filters if kind in (family, None)
            ]
            for family in (4, 6)
        }
        bgp["neighbors"] = [
            self.neighbour(f"10.{number}.0.{n + 1}", by_family[4])
            for n in range(self.rng.randrange(0, 3))
        ]
        bgp["defaultRoute"] = self.default_route(by_family[4] + by_family[6])
        if chance(self.rng, 0.3):
            v6 = self.fill("segments", "[]", "bgp", "v6Detail")
            v6["filters"] = []
            v6["neighbors"] = [
                self.neighbour(f"2001:db8::{number}:{n + 1}", by_family[6])
                for n in range(self.rng.randrange(0, 3))
            ]
            v6["defaultRoute"] = self.default_route(by_family[6])
            bgp["v6Detail"] = v6
        return bgp

    def bgp_filter(self, n: int, number: int) -> tuple[Raw, int | None]:
        held = self.fill("segments", "[]", "bgp", "filters", "[]")
        kind = self.rng.choice([4, 6, None])
        rules: list[Raw] = []
        for r in range(self.rng.randrange(1, 3)):
            match kind:
                case 4:
                    match = {"type": "PREFIX", "value": f"10.{number}.{r}.0/24"}
                case 6:
                    match = {"type": "PREFIXV6", "value": f"2001:db8:{number}:{r}::/64"}
                case _:
                    match = {"type": "COMMUNITY", "value": f"65000:{r}"}
            action = self.rng.choice(["PERMIT", "DENY"])
            rules.append({"match": match, "action": {"type": action}})
        held.update({"id": self.uuid(), "name": f"Filter {n}", "rules": rules})
        return held, kind

    def filter_ids(self, ids: list[str]) -> Raw:
        return {"ids": _some(self.rng, ids)}

    def default_route(self, ids: list[str]) -> Raw:
        held = self.fill("segments", "[]", "bgp", "defaultRoute")
        options: list[list[str]] = [["sameAsOutbound"], [], *([i] for i in ids)]
        if chance(self.rng, 0.7):
            held["defaultRouteFilterIds"] = self.rng.choice(options)
        return held

    def neighbour(self, ip: str, ids: list[str]) -> Raw:
        held = self.fill("segments", "[]", "bgp", "neighbors", "[]")
        keepalive = self.rng.choice([10, 30, 60])
        held.update(
            {
                "neighborIp": ip,
                "maxHop": "2" if held.get("localIP") else "1",
                "keepalive": str(keepalive),
                "holdtime": str(keepalive * self.rng.choice([1, 3])),
                "inboundFilter": self.filter_ids(ids),
                "outboundFilter": self.filter_ids(ids),
                "sourceInterface": "",
            }
        )
        options: list[list[str]] = [["sameAsOutbound"], [], *([i] for i in ids)]
        if chance(self.rng, 0.5):
            held["defaultRouteFilterIds"] = self.rng.choice(options)
        if chance(self.rng, 0.3):
            held.update({"localIP": f"10.250.0.{self.next()}", "maxHop": "2"})
        return held

    def netflow(self) -> Raw:
        held = self.fill("segments", "[]", "netflow")
        collectors = held.get("collectors")
        held["enabled"] = (
            is_list(collectors) and bool(collectors) and chance(self.rng, 0.7)
        )
        return held

    def bfd(self) -> Raw:
        held = self.fill("segments", "[]", "bfd")
        held["rules"] = [
            {
                **self.fill("segments", "[]", "bfd", "rules", "[]"),
                "localAddress": f"10.1.{n}.1",
                "peerAddress": f"10.1.{n}.2",
            }
            for n in range(self.rng.randrange(0, 3))
        ]
        return held


def rng_count(rng: Chooser) -> int:
    return rng.randrange(1, 3)


def node_fields(node: Union, held: Raw) -> set[str]:
    assert node.tag is not None
    index = node.tag.read(held)
    variant = node.variants[index] if index is not None else None
    return {f.wire for f in variant.fields} if isinstance(variant, Object) else set()


def _without_refs(value: Json) -> Json:
    if is_dict(value):
        return {k: _without_refs(v) for k, v in value.items() if k != "ref"}
    if is_list(value):
        return [_without_refs(v) for v in value]
    return value


def _typical_parts(value: Json) -> Json:
    found = _without_refs(value)
    held = found.get("segments") if is_dict(found) else None
    for entry in held if is_list(held) else []:
        direct = entry.get("edgeDirect") if is_dict(entry) else None
        provider = direct.get("provider") if is_dict(direct) else None
        if is_dict(provider):
            provider["ref"] = EDGE_DIRECT
        dns = entry.get("dns") if is_dict(entry) else None
        if is_dict(dns):
            dns.update({slot: {"ref": f"{MODULE}:dns:{slot}"} for slot in DNS_SLOTS})
        css = entry.get("css") if is_dict(entry) else None
        if is_dict(css):
            css.pop("sites", None)
    return found


def _running(edge: Json, profile: Json, family: str) -> Sets:
    return running_sets({MODULE: edge}, {MODULE: profile}, family)


def _sourced(rng: Chooser, value: Json, members: Members, share: float) -> Json:
    if not chance(rng, share):
        return value
    return with_members(DS, value, members, rng)[0]


def _drop_kept(value: Json, parts: list[str]) -> None:
    if not is_dict(value):
        return
    head, *tail = parts
    key = head.removesuffix("[]")
    if not tail:
        value.pop(key, None)
    elif head != key:
        rows = value.get(key)
        if is_list(rows):
            for row in rows:
                _drop_kept(row, tail)
    elif key in value:
        _drop_kept(value[key], tail)


def _profile_section(section: Json, keep: tuple[str, ...]) -> Json:
    found = copy_json(section)
    for path in keep:
        _drop_kept(found, path.split("."))
    return found


def _owned_section(
    place: Place, edge: Value, scope: Scope, *, scalar_only: bool = False
) -> dict[str, Json]:
    if not is_dict(edge):
        return {}
    return {
        key: edge[key]
        for key, child in object_children(place, edge)
        if is_owned(child, scope)
        and (not scalar_only or isinstance(child.node, Scalar))
    }


def _stored_section(
    place: Place, edge: Value, profile: Value, rule: LayerFlag, scope: Scope
) -> Value:
    named = place.field
    assert named is not None
    if scope.layer == "profile":
        return edge if isinstance(edge, Absent) else _profile_section(edge, rule.keep)
    if layers.is_local(named, edge):
        return edge
    required = (
        profile.get(rule.drop_without)
        if is_dict(profile) and rule.drop_without
        else None
    )
    if not is_dict(profile) or (
        rule.drop_without and (not is_list(required) or not required)
    ):
        return _owned_section(place, edge, scope, scalar_only=True) or ABSENT
    clean = strip_owned(place, _profile_section(profile, rule.keep), scope)
    resolved = layers.runs_source(named, edge, clean, scope)
    flag = layers.flag_key(named)
    assert flag is not None
    assert is_dict(resolved)
    return {**resolved, **_owned_section(place, edge, scope), flag: False}


def _shape_segment(place: Place, edge: Json, profile: Value, scope: Scope) -> Json:
    if not is_dict(edge) or not isinstance(place.node, Object):
        return edge
    out = dict(edge)
    for named in place.node.fields:
        rule = section_flag(named)
        if rule is None or not any("[]" in path for path in rule.keep):
            continue
        held = named.held_value(edge)
        theirs = named.held_value(profile) if is_dict(profile) else ABSENT
        found = _stored_section(field_place(place, named), held, theirs, rule, scope)
        if (key := named.held_key(edge)) is not None:
            out.pop(key)
        if not isinstance(found, Absent):
            out[named.wire] = found
    return out


def stored_sections(
    root: Object, value: Json, layer: Layer, profile: Value = ABSENT
) -> Json:
    if root.cls is not DS.cls or not is_dict(value):
        return value
    if layer == "edge":
        paired = ntp_paired(value, profile=profile)
        assert is_dict(paired)
        value = paired
    field = root.by_key("segments")
    assert field is not None
    rows = field.held_value(value)
    if not is_list(rows):
        return value
    listing = field_place(root_place(root), field)
    scope = Scope(layer, MODULE)
    theirs = field.held_value(profile) if is_dict(profile) else ABSENT
    segments = [
        _shape_segment(
            item_place(listing, AtStep(index)),
            row,
            layers.counterpart(listing, theirs, AtStep(index), row, scope),
            scope,
        )
        for index, row in enumerate(rows)
    ]
    return {**value, field.wire: segments}


def ds_typical(  # noqa: PLR0913 (the draw and its two optional inputs)
    rng: Chooser,
    layer: Layer,
    family: str,
    segments: int,
    *,
    profile: Json = None,
    ui_share: float = 0.0,
) -> Json:
    base = ds_base(layer, family, rng, ui_share)
    if layer == "profile":
        built = _typical_parts(
            _Build(rng, layer, family, _new_plan(rng, segments, base), base).document()
        )
        members = Members({}, layer, 0.3, named=SOURCES)
        return stored_sections(DS, _sourced(rng, built, members, 0.3), layer)
    if not is_dict(profile):
        profile = ds_typical(rng, "profile", family, segments, ui_share=ui_share)
    assert is_dict(profile)
    plan = _plan_of(profile) if _planned(profile) else _new_plan(rng, segments, base)
    named = _block_names(profile, family)
    built = _typical_parts(_Build(rng, layer, family, plan, base, named).document())
    built = stored_sections(DS, built, layer, profile)
    sets = _running(built, profile, family)
    members = Members(sets, layer, 0.3, spelling(built, profile), named=SOURCES)
    return _sourced(rng, built, members, 0.5)


def _case(
    rng: Chooser, layer: Layer, family: str, count: int, ui_share: float
) -> tuple[Layer, Json, Sets]:
    profile = ds_typical(rng, "profile", family, count, ui_share=ui_share)
    if layer == "profile":
        return layer, profile, {}
    edge = ds_typical(rng, "edge", family, count, profile=profile, ui_share=ui_share)
    return layer, edge, _running(edge, profile, family)


TYPICAL: Final = 0.75


def typical_parts(root: Object, value: Json) -> Json:
    return _typical_parts(value) if root.cls is DS.cls else value


def _dropped(field: Field, layer: Layer) -> bool:
    return layers.misplaced(field, layer)


def _held(node: Node, value: Json, layer: Layer) -> Json:
    if isinstance(node, Union):
        chosen = _variant(node, value)
        return value if chosen is None else _held(chosen, value, layer)
    if isinstance(node, Object) and is_dict(value):
        return {
            key: item if named is None else _held(named.node, item, layer)
            for key, item in value.items()
            if (named := node.by_wire_or_key.get(key)) is None
            or not _dropped(named, layer)
        }
    if isinstance(node, List) and is_list(value):
        return [_held(node.item, item, layer) for item in value]
    if isinstance(node, Map) and is_dict(value):
        return {key: _held(node.value, item, layer) for key, item in value.items()}
    return value


def own_layer(root: Object, value: Json, layer: Layer | None) -> Json:
    if root.cls is not DS.cls or layer is None:
        return value
    return _held(root, value, layer)


def _neighbours(value: Json) -> Iterator[dict[str, Json]]:
    held = value.get("segments") if is_dict(value) else None
    for entry in held if is_list(held) else []:
        bgp = entry.get("bgp") if is_dict(entry) else None
        if not is_dict(bgp):
            continue
        six = bgp.get("v6Detail")
        for found in (
            bgp.get("neighbors"),
            six.get("neighbors") if is_dict(six) else None,
        ):
            yield from (n for n in (found if is_list(found) else []) if is_dict(n))


def _without_address(neighbour: dict[str, Json]) -> dict[str, Json]:
    return {key: item for key, item in neighbour.items() if key != "neighborIp"}


def kept_addresses(root: Object, s: Json, t: Json) -> Json:
    if root.cls is not DS.cls:
        return t
    stored = {n["id"]: n for n in _neighbours(s) if isinstance(n.get("id"), str)}
    t = copy_json(t)
    for n in _neighbours(t):
        held = stored.get(n.get("id")) if isinstance(n.get("id"), str) else None
        if held is None or n.get("neighborIp") == held.get("neighborIp"):
            continue
        if _without_address(n) != _without_address(held):
            n["neighborIp"] = held.get("neighborIp")
    return t


def _profile_families(profile: Value) -> list[str]:
    models = profile.get("models") if is_dict(profile) else None
    return sorted(key for key in models if key in FAMILIES) if is_dict(models) else []


def typical_document(
    root: Object,
    rng: Chooser,
    layer: Layer | None,
    ui_share: float = 0.0,
    profile: Value = ABSENT,
) -> Json | None:
    if root.cls is not DS.cls:
        return None
    paired = layer == "edge" and is_dict(profile) and _planned(profile)
    if not paired and not chance(rng, TYPICAL):
        return None
    return _typical(
        rng, rng.choice(LAYERS) if layer is None else layer, ui_share, profile
    )


def typical_profile(root: Object, rng: Chooser, ui_share: float) -> Json | None:
    if root.cls is not DS.cls:
        return None
    return _typical(rng, "profile", ui_share, ABSENT)


def _typical(rng: Chooser, layer: Layer, ui_share: float, profile: Value) -> Json:
    families = _profile_families(profile) if layer == "edge" else []
    return ds_typical(
        rng,
        layer,
        rng.choice(families or sorted(FAMILIES)),
        rng.randrange(0, 3),
        profile=None if isinstance(profile, Absent) else profile,
        ui_share=ui_share,
    )


@st.composite
def device_settings_cases(
    draw: st.DrawFn, ui_share: float = 0.0
) -> tuple[Layer, Json, Sets]:
    rng = draw(st.randoms(use_true_random=False))
    layer = draw(st.sampled_from(LAYERS))
    family = draw(st.sampled_from(sorted(FAMILIES)))
    return _case(rng, layer, family, draw(st.integers(0, 2)), ui_share)


def nsd_lists(value: Json) -> dict[tuple[str, str], list[Json]]:
    found: dict[tuple[str, str], list[Json]] = {}
    held = value.get("segments") if is_dict(value) else None
    for entry in held if is_list(held) else []:
        if not is_dict(entry) or not is_dict(segment := entry.get("segment")):
            continue
        routes = entry.get("routes")
        for name in NSD_LISTS:
            items = routes.get(name) if is_dict(routes) else None
            found[str(segment.get("name")), name] = (
                list(items) if is_list(items) else []
            )
    return found


def _zero(route: Raw) -> bool:
    return (route.get("cidrIp"), str(route.get("cidrPrefix"))) == ZERO


def nsd_edited(rng: Chooser, value: Json) -> Json:
    edited = copy_json(value)
    held = edited.get("segments") if is_dict(edited) else None
    for entry in held if is_list(held) else []:
        routes = entry.get("routes") if is_dict(entry) else None
        for name in NSD_LISTS:
            items = routes.get(name) if is_dict(routes) else None
            for route in items if is_list(items) else []:
                if not is_dict(route) or not chance(rng, 0.5):
                    continue
                route["cost"] = rng.randrange(0, 100)
                route["preferred"] = chance(rng, 0.5)
                route["advertise"] = chance(rng, 0.5) and not _zero(route)
    return edited


type Inactive = tuple[Steps, Field]


def _variant(node: Union, value: Json) -> Node | None:
    if node.tag is not None:
        index = node.tag.read(value)
        return None if index is None else node.variants[index]
    return next(
        (v for v in node.variants if isinstance(v, Object) == is_dict(value)), None
    )


type _Holders = tuple[tuple[Object, Raw], ...]


def _active(holders: _Holders, used: UsedOnlyWhen, scope: Scope) -> bool:
    if used.above >= len(holders):
        return True
    node, value = holders[-1 - used.above]
    named = node.by_wire_or_key.get(used.field)
    now: Json | Absent = (
        value.get(used.field, ABSENT) if named is None else named.held_value(value)
    )
    if isinstance(now, Absent) and named is not None:
        now = default_of(named, scope)

    def among(values: tuple[Json, ...]) -> bool:
        return not isinstance(now, Absent) and any(now == v for v in values)

    return not ((used.values and not among(used.values)) or among(used.unless))


def _inactive_fields(
    node: Object, value: Raw, at: Steps, scope: Scope, holders: _Holders
) -> Iterator[Inactive]:
    holders = (*holders, (node, value))
    for f in node.fields:
        if scope.layer is not None and layers.misplaced(f, scope.layer):
            continue
        used = f.annotation(UsedOnlyWhen)
        if used is not None and not _active(holders, used, scope):
            yield (*at, f.wire), f
            continue
        held = f.held_value(value)
        if not isinstance(held, Absent):
            yield from _inactive(
                f.node, held, (*at, f.held_key(value) or f.wire), scope, holders
            )


def _inactive(
    node: Node, value: Json, at: Steps, scope: Scope, holders: _Holders = ()
) -> Iterator[Inactive]:
    if isinstance(node, Union):
        chosen = _variant(node, value)
        if chosen is not None:
            yield from _inactive(chosen, value, at, scope, holders)
    elif isinstance(node, Object) and is_dict(value):
        yield from _inactive_fields(node, value, at, scope, holders)
    elif isinstance(node, List) and is_list(value):
        for index, item in enumerate(value):
            yield from _inactive(node.item, item, (*at, index), scope, holders)
    elif isinstance(node, Map) and is_dict(value):
        for key, item in value.items():
            yield from _inactive(node.value, item, (*at, key), scope, holders)


def inactive_places(root: Object, value: Json, scope: Scope) -> list[Inactive]:
    return list(_inactive(root, value, (), scope))


def with_inactive(root: Object, value: Json, place: Inactive, rng: Chooser) -> Json:
    del root
    steps, named = place
    changed = copy_json(value)
    holder: Json = changed
    for step in steps[:-1]:
        if isinstance(step, int):
            holder = cast("list[Json]", holder)[step]
        else:
            holder = cast("dict[str, Json]", holder)[step]
    assert is_dict(holder)
    now = holder.get(named.wire, ABSENT)
    for _ in range(20):
        drawn = generate(named.node, rng, max_depth=3)
        if isinstance(now, Absent) or drawn != now:
            holder[named.wire] = drawn
            break
    return changed


NAMING: Final = 0.5
SELECTOR_SHARE: Final = 0.15
SELECTED: Final = ("QOS", "firewall")


@dataclass(frozen=True, slots=True)
class SelectorCase:
    kind: Layer
    modules: Mapping[str, Json]
    profile: Mapping[str, Json] | None
    model: str
    named: int


def _segment(descriptor: Json) -> tuple[int, str, str, int]:
    assert is_dict(descriptor)
    number = cast("int", descriptor["segmentId"])
    logical = str(uuid.uuid5(uuid.NAMESPACE_URL, f"segment-{number}"))
    return number, cast("str", descriptor["name"]), logical, 500 + number


def _descriptors_of(value: Json) -> list[Json]:
    held = value.get("segments") if is_dict(value) else None
    return [e["segment"] for e in held if is_dict(e)] if is_list(held) else []


def qos_rules(rng: Chooser) -> list[Raw]:
    templates = cast("list[Raw]", segment_template("QOS")["rules"])
    return [
        {**rule, "ruleLogicalId": str(uuid.UUID(int=rng.randrange(2**128)))}
        for rule in _some(rng, templates, 3)
    ]


def selected_modules(rng: Chooser, settings: Json) -> dict[str, Json]:
    segments = [_segment(d) for d in _descriptors_of(settings)]
    qos: list[Json] = [qos_entry(s, rules=qos_rules(rng)) for s in segments]
    firewall: list[Json] = [
        firewall_entry(s, rule_logical_id=str(uuid.UUID(int=rng.randrange(2**128))))
        for s in segments
    ]
    return {"QOS": {"segments": qos}, "firewall": {"segments": firewall}}


def with_selectors(
    rng: Chooser, modules: Mapping[str, Json], members: Members
) -> tuple[dict[str, Json], int]:
    found = dict(modules)
    named = 0
    for module in SELECTED:
        if module in found:
            root = schema_of(MODULE_ROOTS[module])
            found[module], count = with_members(root, found[module], members, rng)
            named += count
    return found, named


def selector_case(rng: Chooser, ui_share: float = 0.0) -> SelectorCase:
    kind = rng.choice(LAYERS)
    family = rng.choice(sorted(FAMILIES))
    count = rng.randrange(0, 3)
    profile = ds_typical(rng, "profile", family, count, ui_share=ui_share)
    settings, held = profile, None
    sets = provided(DS, profile, Scope("profile", MODULE))
    if kind == "edge":
        settings = ds_typical(
            rng, "edge", family, count, profile=profile, ui_share=ui_share
        )
        held = {MODULE: profile}
        sets = _running(settings, profile, family)
    modules = {MODULE: settings, **selected_modules(rng, settings)}
    named = 0
    if chance(rng, NAMING):
        members = Members(sets, kind, SELECTOR_SHARE, spelling(settings, profile))
        modules, named = with_selectors(rng, modules, members)
    return SelectorCase(kind, modules, held, family, named)


def selector_cases(ui_share: float = 0.0) -> st.SearchStrategy[SelectorCase]:
    return st.randoms(use_true_random=False).map(
        lambda rng: selector_case(rng, ui_share)
    )
