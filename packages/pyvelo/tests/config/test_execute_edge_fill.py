import asyncio
from collections.abc import Callable
from dataclasses import replace
from ipaddress import IPv4Interface
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Final

import pytest
from config_strategies import edges
from execute_helpers import (
    U1,
    context_for,
    converged,
    device_settings_row,
    record_all,
    run,
    sent_since,
    steps_of,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_behaviours import Row
from fill_helpers import completed_settings, row_named
from hypothesis import given, settings
from hypothesis import strategies as st
from lab_stages import SPOKE_EDGES_STAGE
from pydantic import BaseModel, ValidationError
from pyvelo.config.bindings.helpers import as_object, edge_profile_data, module_data
from pyvelo.config.bindings.module_writes import module_payload
from pyvelo.config.compliance import PutModule, completing_steps
from pyvelo.config.execute_context import Context
from pyvelo.config.execute_write import ModuleWrite, build_write, put_data
from pyvelo.config.load import Documents
from pyvelo.config.model.edge_vlans import EdgeVlan
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import Write, render_step
from pyvelo.core.json import Json, copy_json
from schedule_helpers import SPOKE_1

type Edit = Callable[[Row], None]

NEW_CORP: Final = EdgeVlan(address=IPv4Interface("10.1.10.2/24"))
ROUTED_KEYS_ADDED: Final = (
    "multicast",
    "radiusAuthentication",
    "rpf",
    "trusted",
    "evdslModemAttached",
    "advertise",
    "underlayAccounting",
)


def corp_moved_guest_dropped() -> Documents:
    edge = U1.edges[SPOKE_1.name]
    spoke = edge.model_copy(update={"vlans": {"corp": NEW_CORP}})
    return replace(U1, edges={**U1.edges, SPOKE_1.name: spoke})


def network(data: Row, name: str) -> Row:
    return row_named(data["lan"]["networks"], name)


def spoke_settings(fake: FakeVco) -> Row:
    (edge_id,) = (
        e for e, row in fake.store.edges.items() if row["name"] == SPOKE_1.name
    )
    return device_settings_row(fake, fake.store.stacks[edge_id].edge)


def profile_settings_by_edge_row(fake: FakeVco) -> dict[int, Row]:
    return {
        device_settings_row(fake, edge_config)["id"]: device_settings_row(
            fake, profile_config
        )["data"]
        for edge_config, profile_config in fake.store.stacks.values()
    }


def voice_without_ospf(data: Row) -> None:
    del network(data, "voice")["ospf"]


async def spoke_context(tmp_path: Path, *, edge: Edit = lambda _: None) -> Context:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    edge(spoke_settings(fake)["data"])
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, U1, store)
    return await context_for(fake, corp_moved_guest_dropped(), store)


def spoke_write(context: Context) -> Write:
    (step,) = (
        s
        for s in steps_of(context, corp_moved_guest_dropped())
        if isinstance(s, Write) and s.resource == SPOKE_1
    )
    return step


def built(context: Context) -> ModuleWrite:
    return build_write(spoke_write(context), context.snapshot, context)


def spoke_line(context: Context) -> str:
    return spoke_line_of(context, spoke_write(context))


def spoke_line_of(context: Context, step: Write) -> str:
    steps = completing_steps(
        (step,),
        context.decisions,
        context.fill,
        context.snapshot,
        put=lambda write: put_data(write, context.snapshot, context),
    )
    return render_step(steps[0])


class _Port(BaseModel):
    speed: int


def _refused(*_: object, new: bool, **_options: object) -> None:
    _Port.model_validate({"speed": "fast", "new": new})


async def test_a_write_the_model_refuses_has_no_plan_time_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = await spoke_context(tmp_path)
    monkeypatch.setattr("pyvelo.config.execute_write.written", _refused)
    with pytest.raises(ValidationError):
        _refused(new=False)
    assert put_data(spoke_write(context), context.snapshot, context) is None


async def test_an_edge_write_fills_every_vlan_row_and_every_routed_row(
    tmp_path: Path,
) -> None:
    context = await spoke_context(tmp_path, edge=voice_without_ospf)
    data: Row = built(context).data
    assert (network(data, "corp")["cidrIp"], network(data, "guest")["cidrIp"]) == (
        "10.1.10.2",
        None,
    )
    for name in ("corp", "guest", "voice"):
        row = network(data, name)
        assert (row["override"], row["fixedIp"]) == (False, [])
        assert (row["dhcp"]["override"], row["ospf"]["override"]) == (False, False)
    for row in data["routedInterfaces"]:
        assert all(key in row for key in ROUTED_KEYS_ADDED), row["name"]
        assert row["v6Detail"]["clientPrefixDelegation"] is not None
        lag = row["name"].startswith("LAG")
        assert ("lacp" in row, "slaveInterfaces" in row) == (lag, lag)
    wire = context.snapshot.edges[SPOKE_1.name]
    profile = edge_profile_data(wire, "deviceSettings")
    assert completed_settings(data, profile) == data


async def test_an_edge_vlan_row_without_ospf_takes_the_profile_rows(
    tmp_path: Path,
) -> None:
    context = await spoke_context(tmp_path, edge=voice_without_ospf)
    wire = context.snapshot.edges[SPOKE_1.name]
    profile = edge_profile_data(wire, "deviceSettings")
    ospf = network(profile, "voice")["ospf"]
    assert network(built(context).data, "voice")["ospf"] == ospf | {"override": False}


async def test_an_override_vlan_row_is_left_as_it_is(tmp_path: Path) -> None:
    context = await spoke_context(tmp_path)
    step = spoke_write(context)
    wire = context.snapshot.edges[SPOKE_1.name]
    voice = network(module_data(wire, "deviceSettings"), "voice")
    voice["override"] = True
    del voice["ospf"]
    held = copy_json(voice)
    data = build_write(step, context.snapshot, context).data
    assert network(data, "voice") == held


async def test_an_edge_write_names_the_blocks_it_adds_to_rows_it_leaves(
    tmp_path: Path,
) -> None:
    def guest_without_fixed_ips(data: Row) -> None:
        del network(data, "guest")["fixedIp"]
        voice = network(data, "voice")
        voice["dhcp"]["override"] = voice["ospf"]["override"] = False

    context = await spoke_context(tmp_path, edge=guest_without_fixed_ips)
    assert network(built(context).data, "guest")["fixedIp"] == []
    line = spoke_line(context)
    assert line.startswith(
        "write Edge ut1-spoke-1 deviceSettings (completes: added routedInterfaces."
    )
    assert "lan.networks" not in line


async def test_an_edge_write_names_a_shared_rows_missing_blocks(
    tmp_path: Path,
) -> None:
    context = await spoke_context(tmp_path, edge=voice_without_ospf)
    assert spoke_line(context).startswith(
        "write Edge ut1-spoke-1 deviceSettings (completes: added"
        " lan.networks.ospf, lan.networks.dhcp.override, lan.networks.ospf.override,"
        " routedInterfaces."
    )


async def test_an_edge_write_whose_put_changes_nothing_sends_no_fill(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, U1, store)
    context = await context_for(fake, U1, store)
    step = Write(SPOKE_1, "deviceSettings", (), "build")
    assert not build_write(step, context.snapshot, context).changes
    assert spoke_line_of(context, step) == "write Edge ut1-spoke-1 deviceSettings"


async def test_an_edge_write_changing_only_refs_names_the_blocks_it_carries(
    tmp_path: Path,
) -> None:
    context = await spoke_context(tmp_path, edge=voice_without_ospf)
    step = spoke_write(context)
    _, held, held_refs = module_payload(
        context.snapshot.edges[SPOKE_1.name], "deviceSettings"
    )
    changed_refs: dict[str, Json] = {**held_refs, "added": {"id": 1}}
    steps = completing_steps(
        (step,),
        context.decisions,
        context.fill,
        context.snapshot,
        put=lambda _: PutModule(held, changed_refs),
    )
    assert render_step(steps[0]).startswith(
        "write Edge ut1-spoke-1 deviceSettings (completes: added lan.networks.ospf,"
    )


@st.composite
def drawn_edge_values(draw: st.DrawFn) -> Documents:
    drawn = {
        name: edge.model_copy(update={"vlans": new.vlans, "interfaces": new.interfaces})
        for name, edge in U1.edges.items()
        for new in [
            draw(
                edges(U1.profiles[edge.profile], name, licensed=True, model=edge.model)
            )
        ]
    }
    return replace(U1, edges=drawn)


def test_every_edge_settings_write_carries_the_fill_and_converges() -> None:
    seen: list[int] = []

    @settings(max_examples=max(settings().max_examples // 4, 10), deadline=None)
    @given(drawn_edge_values())
    def check(docs: Documents) -> None:
        with TemporaryDirectory() as folder:
            root = Path(folder)
            fake = FakeVco(SPOKE_EDGES_STAGE)
            asyncio.run(record_all(fake, U1, FolderStore(root, U1.target.name)))
            since = len(fake.calls)
            assert asyncio.run(run(fake, docs, root)).ok
            profiles = profile_settings_by_edge_row(fake)
            for method, params in sent_since(fake, since):
                if method == UPDATE and (number := params["id"]) in profiles:
                    assert isinstance(number, int)
                    data = as_object(as_object(params["_update"]).get("data"))
                    assert completed_settings(data, profiles[number]) == data
                    seen.append(number)
            assert asyncio.run(converged(fake, docs, root))

    check()
    assert seen
