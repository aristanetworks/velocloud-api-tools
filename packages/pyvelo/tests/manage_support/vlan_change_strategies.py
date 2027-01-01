"""Changes of a profile's VLANs and ports and of its two edges, from files to files.

number = what stands for one VLAN, whatever its VLAN ID and name; it gives the
    VLAN its names and its networks.
"""

from collections.abc import Collection, Mapping
from dataclasses import dataclass, replace
from datetime import timedelta
from ipaddress import IPv4Interface
from typing import Final, Literal, NamedTuple

from hypothesis import strategies as st
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, Profile
from pyvelo.manage.model.edge_overrides import EdgeOverrides, SwitchedOverride
from pyvelo.manage.model.edge_vlans import EdgeVlan, LocalVlan, VlanOverride
from pyvelo.manage.model.profile import Access, Disabled, Trunk
from pyvelo.manage.model.vlan import DhcpServer, PerEdge, Shared, Vlan
from pyvelo.manage.validate import check
from schedule_documents import DOCS
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2

EDGES: Final = {SPOKE_1.name: 1, SPOKE_2.name: 2}
PORTS: Final = ("GE1", "GE2")
_NUMBERS: Final = range(1, 6)
_IDS: Final = (10, 20, 21, 30, 40, 50)
_NAMES: Final = ("corp", "guest", "voice", "cams", "lab")
NET_OF_NAME: Final = {
    name + ending: number
    for number, name in enumerate(_NAMES, 1)
    for ending in ("", "-new")
}


@dataclass(frozen=True)
class DrawnVlan:
    number: int
    vlan_id: int
    renamed: bool = False
    shared: bool = False
    host: int = 1
    """The last number of each edge's own address."""
    lease: int = 24

    @property
    def name(self) -> str:
        return _NAMES[self.number - 1] + ("-new" if self.renamed else "")

    def address(self, edge: str) -> IPv4Interface:
        return IPv4Interface(f"10.{EDGES[edge]}.{self.number}.{self.host}/24")


class DrawnPort(NamedTuple):
    mode: Literal["access", "trunk", "disabled"]
    numbers: frozenset[int] = frozenset()
    untagged: int | None = None


type Ports = Mapping[str, DrawnPort]
type Vlans = Mapping[int, DrawnVlan]


@dataclass(frozen=True)
class DrawnEdge:
    taken: frozenset[int]
    """The numbers of the profile's VLANs that the edge takes over."""
    local: Vlans
    ports: Ports
    """The ports that the edge takes over."""


@dataclass(frozen=True)
class Files:
    vlans: Vlans
    ports: Ports
    edges: Mapping[str, DrawnEdge]

    def on(self, edge: str) -> Vlans:
        return {**self.vlans, **self.edges[edge].local}


NO_VLANS: Final = Files(
    {},
    dict.fromkeys(PORTS, DrawnPort("disabled")),
    dict.fromkeys(EDGES, DrawnEdge(frozenset(), {}, {})),
)


class Change(NamedTuple):
    before: Files
    after: Files
    stop: int
    """Picks the write that a stopped run ends after."""

    def replaced(self, edge: str) -> frozenset[int]:
        after = {vlan.vlan_id for vlan in self.after.vlans.values()}
        local = {v.vlan_id: v.name for v in self.after.edges[edge].local.values()}
        return frozenset(
            vlan.vlan_id
            for vlan in self.before.vlans.values()
            if vlan.vlan_id not in after
            and local.get(vlan.vlan_id, vlan.name) != vlan.name
        )

    def gets_another_id(self, edge: str, number: int) -> bool:
        before, after = self.before.on(edge), self.after.on(edge)
        return before[number].vlan_id != after[number].vlan_id

    def trades_ids(self, edge: str, number: int) -> bool:
        before, after = self.before.on(edge), self.after.on(edge)
        return before[number].vlan_id in {
            vlan.vlan_id for vlan in after.values()
        } or after[number].vlan_id in {vlan.vlan_id for vlan in before.values()}

    def loses_a_shared_vlan_beside(self, edge: str, number: int) -> bool:
        left = {vlan.vlan_id for vlan in self.after.vlans.values()}
        return any(
            number in drawn.numbers
            and any(
                self.before.vlans[other].shared
                and self.before.vlans[other].vlan_id not in left
                for other in drawn.numbers
            )
            for port, drawn in self.before.ports.items()
            if port not in self.before.edges[edge].ports
        )


def _ports(numbers: Collection[int]) -> st.SearchStrategy[DrawnPort]:
    def trunks(carried: frozenset[int]) -> st.SearchStrategy[DrawnPort]:
        untagged = st.none() | st.sampled_from(sorted(carried))
        return untagged.map(lambda number: DrawnPort("trunk", carried, number))

    known = st.sampled_from(sorted(numbers))
    return st.one_of(
        known.map(lambda number: DrawnPort("access", frozenset({number}), number)),
        st.frozensets(known, min_size=1).flatmap(trunks),
        st.just(DrawnPort("disabled")),
    )


def _less(port: DrawnPort, numbers: Collection[int]) -> DrawnPort | None:
    left = port.numbers.intersection(numbers)
    if port.mode != "disabled" and not left:
        return None
    untagged = port.untagged if port.untagged in left else None
    return port._replace(numbers=left, untagged=untagged)


@st.composite
def _ports_after(
    draw: st.DrawFn, before: Ports, numbers: Collection[int], *, taken_over: bool
) -> dict[str, DrawnPort]:
    found: dict[str, DrawnPort] = {}
    for port in PORTS:
        was = before.get(port)
        kept = None if was is None else _less(was, numbers)
        if kept is not None and draw(st.integers(0, 3)):
            found[port] = kept
        elif not taken_over or draw(st.integers(0, 3)) == 0:
            found[port] = draw(_ports(numbers))
    return found


@st.composite
def _edge_after(draw: st.DrawFn, had: DrawnEdge, was: Vlans, vlans: Vlans) -> DrawnEdge:
    local: dict[int, DrawnVlan] = {}
    free = [n for n in _IDS if n not in {vlan.vlan_id for vlan in vlans.values()}]
    for number in _NUMBERS:
        likely = 4 if number in had.local else 1
        if number in vlans or not free or draw(st.integers(0, 4)) >= likely:
            continue
        first = DrawnVlan(number, free[0])
        drawn = had.local.get(number, was.get(number, first))
        if drawn.vlan_id not in free or draw(st.integers(0, 3)) == 0:
            drawn = replace(drawn, vlan_id=draw(st.sampled_from(free)))
        free.remove(drawn.vlan_id)
        local[number] = replace(drawn, shared=False)
    taken = frozenset(
        number
        for number, vlan in vlans.items()
        if not vlan.shared
        and draw(st.integers(0, 3)) >= (1 if number in had.taken else 3)
    )
    ports = _ports_after(had.ports, {*vlans, *local}, taken_over=True)
    return DrawnEdge(taken, local, draw(ports))


@st.composite
def _vlans_after(draw: st.DrawFn, before: Vlans) -> dict[int, DrawnVlan]:
    kept = [number for number in before if draw(st.integers(0, 4))] or [*before][:1]
    found: dict[int, DrawnVlan] = {}
    numbered = {number: draw(st.integers(0, 2)) == 0 for number in kept}
    used = {before[number].vlan_id for number in kept if not numbered[number]}
    for number in kept:
        vlan = before[number]
        if numbered[number]:
            free = [n for n in _IDS if n not in used]
            vlan = replace(vlan, vlan_id=draw(st.sampled_from(free)))
            used.add(vlan.vlan_id)
        match draw(st.integers(0, 9)):
            case 0:
                vlan = replace(vlan, renamed=not vlan.renamed)
            case 1:
                vlan = replace(vlan, host=3 - vlan.host)
            case 2:
                vlan = replace(vlan, shared=not vlan.shared)
            case 3:
                vlan = replace(vlan, lease=36 - vlan.lease)
            case _:
                pass
        found[number] = vlan
    more = int(draw(st.integers(0, 3)) == 0) if before else draw(st.integers(1, 3))
    return found | _added(draw, used, before, more)


def _added(
    draw: st.DrawFn, used: Collection[int], numbers: Collection[int], more: int
) -> dict[int, DrawnVlan]:
    new = draw(
        st.lists(
            st.sampled_from([number for number in _NUMBERS if number not in numbers]),
            min_size=more,
            max_size=more,
            unique=True,
        )
    )
    ids = draw(st.permutations([n for n in _IDS if n not in used]))
    return {
        number: DrawnVlan(number, vlan_id, shared=draw(st.integers(0, 2)) == 0)
        for number, vlan_id in zip(new, ids, strict=False)
    }


@st.composite
def _files_after(draw: st.DrawFn, before: Files) -> Files:
    vlans = draw(_vlans_after(before.vlans))
    edges = {
        name: draw(_edge_after(edge, before.vlans, vlans))
        for name, edge in before.edges.items()
    }
    ports = draw(_ports_after(before.ports, vlans, taken_over=False))
    return Files(vlans, ports, edges)


@st.composite
def vlan_changes(draw: st.DrawFn) -> Change:
    before = draw(_files_after(replace(NO_VLANS, ports={})))
    return Change(before, draw(_files_after(before)), draw(st.integers(0, 11)))


def _stated_port(port: DrawnPort, vlans: Vlans) -> SwitchedOverride:
    ids = tuple(sorted(vlans[number].vlan_id for number in port.numbers))
    untagged = None if port.untagged is None else vlans[port.untagged].vlan_id
    match port.mode:
        case "disabled":
            return Disabled(mode="disabled")
        case "access":
            return Access(mode="access", vlan=ids[0])
        case "trunk":
            return Trunk(mode="trunk", vlans=ids, untagged=untagged or "drop")


def _dhcp(vlan: DrawnVlan) -> DhcpServer:
    return DhcpServer(mode="server", lease=timedelta(hours=vlan.lease))


def _profile(files: Files) -> Profile:
    spoke = DOCS.profiles[SPOKE.name]
    family = spoke.models["edge6X0"]
    vlans = {
        vlan.vlan_id: Vlan(
            name=vlan.name,
            addressing=Shared(
                mode="shared", address=IPv4Interface(f"172.16.{number}.1/24")
            )
            if vlan.shared
            else PerEdge(mode="per_edge"),
            advertise=True,
            dhcp=_dhcp(vlan),
        )
        for number, vlan in files.vlans.items()
    }
    ports = {
        port: _stated_port(drawn, files.vlans) for port, drawn in files.ports.items()
    }
    interfaces = {**family.interfaces, **ports}
    models = {"edge6X0": family.model_copy(update={"interfaces": interfaces})}
    return Profile.model_validate({**dict(spoke), "vlans": vlans, "models": models})


def _edge(name: str, files: Files) -> Edge:
    stored, drawn = DOCS.edges[name], files.edges[name]
    vlans = files.on(name)
    overrides = EdgeOverrides(
        interfaces={p: _stated_port(port, vlans) for p, port in drawn.ports.items()},
        vlans={
            vlans[number].vlan_id: VlanOverride(
                address=vlans[number].address(name),
                advertise=True,
                dhcp=_dhcp(vlans[number]),
            )
            for number in drawn.taken
        },
    )
    stated = {
        "vlans": {
            vlan.vlan_id: EdgeVlan(address=vlan.address(name))
            for number, vlan in files.vlans.items()
            if not vlan.shared and number not in drawn.taken
        },
        "local_vlans": {
            vlan.vlan_id: LocalVlan(
                name=vlan.name,
                address=vlan.address(name),
                advertise=True,
                dhcp=_dhcp(vlan),
            )
            for vlan in drawn.local.values()
        },
        "interfaces": {
            port: own
            for port, own in stored.interfaces.items()
            if port not in drawn.ports
        },
        "overrides": overrides if drawn.ports or drawn.taken else None,
    }
    return Edge.model_validate({**dict(stored), **stated})


def as_documents(files: Files) -> Documents:
    edges = {name: _edge(name, files) for name in EDGES}
    return check(
        replace(
            DOCS,
            profiles={**DOCS.profiles, SPOKE.name: _profile(files)},
            edges={**DOCS.edges, **edges},
        )
    )
