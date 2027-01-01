import asyncio
import functools
import pickle
from collections import Counter
from collections.abc import Mapping
from typing import Final, NamedTuple

from execute_helpers import run_on, settings_of, writes
from fake_vco import FakeVco
from hypothesis import HealthCheck, event, given, settings
from port_views import port_row, vlan_rows, watched
from pyvelo.manage.load import Documents
from pyvelo.manage.port_vlans import PortState, is_visit
from pyvelo.manage.run_report import render_report
from pyvelo.manage.state_store import Store
from vlan_change_strategies import (
    EDGES,
    NET_OF_NAME,
    NO_VLANS,
    PORTS,
    Change,
    as_documents,
    vlan_changes,
)

MOST_REFUSED: Final = 0.4


class Row(NamedTuple):
    number: int
    address: str | None


class Seen(NamedTuple):
    ports: Mapping[tuple[str, str], PortState]
    vlans: Mapping[str, Mapping[int, Row]]
    """The VLANs of each edge, by VLAN ID."""


def port_state(fake: FakeVco, edge: str, port: str) -> PortState:
    row = port_row(fake, edge, port)
    if row.get("disabled"):
        return PortState("disabled", frozenset(), None)
    vlans = frozenset(row["vlanIds"])
    untagged = row.get("untaggedVlan")
    if row["portMode"] == "access":
        (untagged,) = vlans
    elif untagged == "drop":
        untagged = None
    return PortState("switched", vlans, untagged)


def look(fake: FakeVco) -> Seen:
    return Seen(
        {
            (edge, port): port_state(fake, edge, port)
            for edge in EDGES
            for port in PORTS
        },
        {
            edge: {
                row["vlanId"]: Row(NET_OF_NAME[row["name"]], row["cidrIp"])
                for row in vlan_rows(fake, edge)
            }
            for edge in EDGES
        },
    )


def check_ports(change: Change, seen: list[Seen], first: Seen, last: Seen) -> None:
    for (edge, port), old in first.ports.items():
        new = last.ports[edge, port]
        replaced = change.replaced(edge)
        for number, now in enumerate(seen):
            between = now.ports[edge, port]
            assert not is_visit(old, between, new, replaced=replaced), (
                f"{edge} {port} goes from {old} through {between} to {new}"
                f" after write {number}"
            )


def addresses(seen: Seen, edge: str) -> dict[int, str]:
    rows = seen.vlans[edge].values()
    return {row.number: row.address for row in rows if row.address is not None}


def may_lack_a_gateway(change: Change, edge: str, number: int, *, had: bool) -> bool:
    # The engine keeps a gateway only for a port that had the VLAN before, whose VLANs
    # the edge can all take over, and only if no other VLAN gets one of the two IDs.
    return change.gets_another_id(edge, number) and (
        not had
        or change.trades_ids(edge, number)
        or change.loses_a_shared_vlan_beside(edge, number)
    )


def check_gateways(change: Change, seen: list[Seen], first: Seen, last: Seen) -> None:
    for (edge, port), old in first.ports.items():
        had, has = addresses(first, edge), addresses(last, edge)
        carried = {first.vlans[edge][vlan_id].number for vlan_id in old.vlans}
        for position, now in enumerate(seen):
            for vlan_id in now.ports[edge, port].vlans:
                number, address = now.vlans[edge][vlan_id]
                if number not in had or number not in has:
                    continue
                if may_lack_a_gateway(change, edge, number, had=number in carried):
                    continue
                assert address in {had[number], has[number]}, (
                    f"{edge} {port} has no gateway on {vlan_id} after write {position}"
                )


class Vco(NamedTuple):
    fake: FakeVco
    store: Store

    def copy(self) -> "Vco":
        fake = pickle.loads(pickle.dumps(self.fake))
        assert isinstance(fake, FakeVco)
        return Vco(fake, Store(self.store.state))

    async def finish(self, docs: Documents) -> None:
        report = await run_on(self.fake, docs, self.store)
        assert report.ok, render_report(report)
        sent = len(writes(self.fake))
        again = await run_on(self.fake, docs, self.store)
        assert again.plan is not None
        assert again.plan.resources == ()
        assert len(writes(self.fake)) == sent


async def applied(docs: Documents) -> Vco:
    vco = Vco(FakeVco(), Store())
    await vco.finish(docs)
    return vco


@functools.cache
def without_vlans() -> Vco:
    return asyncio.run(applied(as_documents(NO_VLANS)))


async def outcome(start: Vco, change: Change) -> str:
    whole = start.copy()
    await whole.finish(as_documents(change.before))
    stopped, docs = whole.copy(), as_documents(change.after)
    sent = len(writes(whole.fake))
    seen = watched(whole.fake, look)
    report = await run_on(whole.fake, docs, whole.store)
    if report.refused is not None:
        assert len(writes(whole.fake)) == sent
        return "refused"
    assert report.ok, render_report(report)
    await whole.finish(docs)
    first, last = seen[0], look(whole.fake)
    check_ports(change, seen, first, last)
    check_gateways(change, seen, first, last)
    assert report.executed is not None
    steps = report.executed.done
    if steps < 2:
        return "one write" if steps else "nothing to do"
    seen = watched(stopped.fake, look)
    limit = 1 + change.stop % (steps - 1)
    report = await run_on(stopped.fake, docs, stopped.store, limit=limit)
    assert report.executed is not None
    assert report.executed.done == limit
    await stopped.finish(docs)
    assert settings_of(stopped.fake) == settings_of(whole.fake)
    check_ports(change, seen, first, last)
    check_gateways(change, seen, first, last)
    return "several writes"


def test_every_generated_vlan_change_keeps_ports_and_gateways() -> None:
    outcomes = Counter[str]()

    @settings(
        max_examples=max(settings().max_examples // 4, 10),
        deadline=None,
        suppress_health_check=[HealthCheck.too_slow],
    )
    @given(vlan_changes())
    def check(change: Change) -> None:
        found = asyncio.run(outcome(without_vlans(), change))
        event(found)
        outcomes[found] += 1

    check()
    assert outcomes["refused"] <= MOST_REFUSED * outcomes.total()
    assert outcomes["several writes"] >= outcomes.total() / 2
