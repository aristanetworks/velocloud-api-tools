from collections.abc import Callable
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from execute_helpers import run, writes
from fake_vco import UPDATE, FakeVco, rpc, snapshot_of
from fake_vco_seed import Row
from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.module_writes import module_payload, put_source
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, parse_path, under
from pyvelo.manage.load import Documents, load_documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.overlay import resource_of
from pyvelo.manage.profile_effects import (
    NOTHING_LANDED,
    edge_after,
    effect_on,
    landing,
    record_landing,
    with_own_write,
)
from pyvelo.manage.read import Observation, Seen, observed_flat, read_snapshot
from pyvelo.manage.state import Building, Sending, State
from pyvelo.manage.state_store import Store
from schedule_edits import (
    GUEST_VLAN,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_vlan,
    trade_vlans,
)
from schedule_helpers import SPOKE, SPOKE_2, edit, load
from state_helpers import owned
from vlan_override_helpers import (
    GUEST,
    SPOKE_2_FILE,
    add_branch_segment,
    append,
    applied,
    spoke_2_vlan,
)

type Edit = Callable[[Path], None]

SHARED_20: Final = "shared, address: 172.16.20.1/24"
TAKEN_OVER: Final[dict[str, Json]] = {
    "segment": "Branch",
    "address": "10.2.20.1/25",
    "advertise": True,
    "pool.start": 20,
}


def vlans(at: str, **vlan: Json) -> dict[FieldPath, Json]:
    return {parse_path(f"{at}.{field}"): value for field, value in vlan.items()}


def profile(
    vlan_id: int = 20, name: str = "guest", *, shared: str | None = None
) -> dict[FieldPath, Json]:
    return vlans(
        f"vlans.{vlan_id}",
        name=name,
        segment="Global Segment",
        addressing={"mode": "shared", "address": shared}
        if shared
        else {"mode": "per_edge", "prefix_length": 24},
        dhcp={"mode": "server"},
        advertise=False,
    )


NONE: Final[Leaves] = {}
OWN: Final = vlans("vlans.20", address="10.2.20.1/24", fixed=[])
TAKEN: Final = vlans("overrides.vlans.20", **TAKEN_OVER)
LOCAL: Final = vlans("local_vlans.20", name="guest", **TAKEN_OVER)
SHARED: Final = profile(shared="172.16.20.1/24")
MOVED: Final = profile(shared="172.16.21.1/24")
FROM_SHARED: Final = vlans("vlans.20", address="172.16.20.1/24", fixed=[])


@pytest.mark.parametrize(
    ("edge", "before", "after", "then"),
    [
        pytest.param(TAKEN, profile(), NONE, LOCAL, id="take-over of a removed VLAN"),
        pytest.param(LOCAL, NONE, profile(), TAKEN, id="local VLAN the profile gets"),
        pytest.param(OWN, profile(), NONE, NONE, id="address of a removed VLAN"),
        pytest.param(OWN, profile(), SHARED, NONE, id="address of a shared VLAN"),
        pytest.param(NONE, SHARED, profile(), FROM_SHARED, id="VLAN made per edge"),
        pytest.param(OWN, profile(), profile(name="lab"), OWN, id="address, renamed"),
        pytest.param(TAKEN, profile(), profile(name="lab"), TAKEN, id="taken, renamed"),
        pytest.param(TAKEN, profile(), SHARED, TAKEN, id="taken, made shared"),
        pytest.param(TAKEN, SHARED, profile(), TAKEN, id="taken, made per edge"),
        pytest.param(LOCAL, NONE, profile(30), LOCAL, id="local, another one added"),
        pytest.param(NONE, SHARED, MOVED, NONE, id="another shared address"),
        pytest.param(NONE, NONE, profile(), NONE, id="VLAN added"),
    ],
)
def test_a_profile_write_gives_the_edge(
    edge: Leaves, before: Leaves, after: Leaves, then: Leaves
) -> None:
    other: Leaves = {("profile",): "ut1-spoke"}
    assert edge_after({**other, **edge}, before, after) == {**other, **then}


POOL_START: Final = parse_path("overrides.vlans.20.pool.start")
TAKEN_NO_POOL: Final = {p: v for p, v in TAKEN.items() if p != POOL_START}
LOCAL_NO_POOL: Final = {
    p: v for p, v in LOCAL.items() if p != parse_path("local_vlans.20.pool.start")
}
OTHER_ADDRESS: Final = vlans("vlans.20", address="10.2.99.1/24", fixed=[])


def replaced(old: Leaves, new: Leaves) -> Sending:
    return Sending(frozenset(old.keys() | new.keys()), new)


@pytest.mark.parametrize(
    ("edge", "recorded", "after", "effect"),
    [
        pytest.param(OWN, OWN, SHARED, replaced(OWN, NONE), id="address removed"),
        pytest.param(TAKEN, TAKEN, NONE, replaced(TAKEN, LOCAL), id="becomes local"),
        pytest.param(OWN, OWN, profile(name="lab"), None, id="nothing changes"),
        pytest.param(TAKEN, NONE, NONE, None, id="taken over by someone else"),
        pytest.param(TAKEN, OWN, NONE, None, id="taken over since it was recorded"),
        pytest.param(OTHER_ADDRESS, OWN, SHARED, None, id="address changed outside"),
        pytest.param(
            TAKEN, {**TAKEN, POOL_START: 30}, NONE, None, id="pool changed outside"
        ),
        pytest.param(
            TAKEN,
            TAKEN_NO_POOL,
            NONE,
            replaced(TAKEN_NO_POOL, LOCAL_NO_POOL),
            id="pool that is not recorded",
        ),
    ],
)
def test_only_what_pyvelo_recorded_is_an_effect(
    edge: Leaves, recorded: Leaves, after: Leaves, effect: Sending | None
) -> None:
    assert effect_on(edge, recorded, profile(), after) == effect


@pytest.mark.parametrize(
    ("held", "known"),
    [
        ("vlans.20.fixed", False),
        ("vlans", False),
        ("local_vlans", False),
        ("overrides.vlans.20", False),
        ("overrides", False),
        ("", False),
        ("vlans.30", True),
        ("overrides.interfaces", True),
    ],
)
def test_a_vlan_the_edge_could_not_show_has_no_effect(
    held: str, *, known: bool
) -> None:
    path = parse_path(held) if held else ()
    effect = effect_on(OWN, OWN, profile(), SHARED, held=[path])
    assert (effect is not None) is known


PORTS: Final = (*(f"GE{n}" for n in range(1, 7)), "SFP1", "SFP2")


def on_an_edge(leaves: Leaves, *held: FieldPath) -> Observation:
    fixed: Leaves = {
        ("kind",): "Edge",
        ("name",): "e",
        ("profile",): "p",
        ("model",): "edge6X0",
        **{("interfaces", port): {} for port in PORTS},
    }
    return Observation(
        resource_of("Edge", {**fixed, **leaves}), dict.fromkeys(held, "")
    )


ON_30: Final = vlans("vlans.30", address="172.16.30.1/24", fixed=[])
BOTH: Final = replaced(OWN, ON_30)
ON_20, ON_BOTH, NO_PATHS = frozenset(OWN), BOTH.fields, frozenset[FieldPath]()


P: Final = ResourceKey("Profile", "p")
AS_WRITTEN: Final = profile(30, "voice")


def on_a_profile(leaves: Leaves, *held: FieldPath) -> Seen:
    named: Leaves = {("kind",): "Profile", ("name",): P.name}
    value = resource_of("Profile", {**named, **leaves})
    return {P: Observation(value, dict.fromkeys(held, ""))}


WRITTEN: Final = on_a_profile(AS_WRITTEN)
ENTRY: Final = Building(
    {
        ("profile",): P.name,
        **under(observed_flat(WRITTEN[P]).leaves, [("vlans",)]),
    },
    BOTH,
)


@pytest.mark.parametrize(
    ("edge", "landed", "unknown"),
    [
        pytest.param(on_an_edge(ON_30), ON_BOTH, NO_PATHS, id="both"),
        pytest.param(
            on_an_edge({**OWN, **ON_30}), frozenset(ON_30), NO_PATHS, id="one not"
        ),
        pytest.param(
            on_an_edge({**ON_30, parse_path("vlans.30.address"): "10.9.30.1/24"}),
            ON_20,
            NO_PATHS,
            id="address changed since",
        ),
        pytest.param(
            on_an_edge(ON_30, ("vlans", "20")), frozenset(ON_30), ON_20, id="one held"
        ),
        pytest.param(on_an_edge(NONE, ("vlans",)), NO_PATHS, ON_BOTH, id="all held"),
        pytest.param(on_an_edge(NONE, ()), NO_PATHS, ON_BOTH, id="edge held"),
    ],
)
def test_an_effect_lands_by_whole_vlans(
    edge: Observation, landed: frozenset[FieldPath], unknown: frozenset[FieldPath]
) -> None:
    assert landing(ENTRY, edge, WRITTEN) == (landed, unknown)


@pytest.mark.parametrize(
    ("seen", "landed", "unknown"),
    [
        pytest.param({}, NO_PATHS, NO_PATHS, id="gone"),
        pytest.param(
            on_a_profile(
                {**profile(), **profile(30, "voice", shared="172.16.30.1/24")}
            ),
            NO_PATHS,
            NO_PATHS,
            id="not written",
        ),
        pytest.param(
            on_a_profile({**profile(), **AS_WRITTEN}),
            frozenset(ON_30),
            NO_PATHS,
            id="one not removed",
        ),
        pytest.param(
            on_a_profile({**AS_WRITTEN, parse_path("vlans.30.name"): "phones"}),
            ON_20,
            NO_PATHS,
            id="one changed since",
        ),
        pytest.param(
            on_a_profile(AS_WRITTEN, ("vlans",)), NO_PATHS, ON_BOTH, id="held"
        ),
    ],
)
def test_an_effect_landed_only_if_the_profile_is_as_written(
    seen: Seen, landed: frozenset[FieldPath], unknown: frozenset[FieldPath]
) -> None:
    assert landing(ENTRY, on_an_edge(ON_30), seen) == (landed, unknown)


def test_a_vlan_that_landed_is_recorded_as_one_that_is_held_stays() -> None:
    recorded = Flat(OWN, frozenset())
    ids = {SPOKE_2: 1}
    state = State(None, ids, frozenset(), {SPOKE_2: recorded}, {SPOKE_2: ENTRY})
    store = Store(owned(state))
    held = landing(ENTRY, on_an_edge(ON_30, ("vlans", "20")), WRITTEN)
    flat = record_landing(store, SPOKE_2, recorded, ENTRY, held)
    assert flat.leaves == {**OWN, **ON_30} == store.state.previous[SPOKE_2].leaves
    assert store.building(SPOKE_2) == Building(ENTRY.reading, replaced(OWN, NONE))
    _ = record_landing(store, SPOKE_2, flat, ENTRY, NOTHING_LANDED)
    assert store.building(SPOKE_2) is None


TAKES_20: Final = {
    **vlans("overrides.vlans.20", **TAKEN_OVER, fixed=[]),
    parse_path("overrides.vlans.20.pool.size"): 30,
}
KEEPS: Final = replaced(OWN, TAKES_20)
EFFECT_ON_30: Final = Building(ENTRY.reading, replaced(NONE, ON_30))


def with_keeps(earlier: Building | None) -> Building:
    entry = with_own_write(OWN, KEEPS, earlier)
    assert entry is not None
    return entry


@pytest.mark.parametrize(
    ("edge", "landed", "unknown"),
    [
        pytest.param(on_an_edge(TAKES_20), KEEPS.fields, NO_PATHS, id="all"),
        pytest.param(on_an_edge(OWN), NO_PATHS, NO_PATHS, id="none"),
        pytest.param(
            on_an_edge(
                {**TAKES_20, parse_path("overrides.vlans.20.address"): "10.2.20.2/25"}
            ),
            NO_PATHS,
            NO_PATHS,
            id="part",
        ),
        pytest.param(
            on_an_edge(NONE, ("overrides", "vlans", "20")),
            NO_PATHS,
            KEEPS.fields,
            id="held",
        ),
    ],
)
def test_an_edges_own_write_landed_whole_or_not_at_all(
    edge: Observation, landed: frozenset[FieldPath], unknown: frozenset[FieldPath]
) -> None:
    assert landing(with_keeps(None), edge, {}) == (landed, unknown)


def test_an_own_write_and_an_effect_on_another_vlan_land_apart() -> None:
    entry = with_keeps(EFFECT_ON_30)
    only_own, only_effect = on_an_edge(TAKES_20), on_an_edge({**OWN, **ON_30})
    assert landing(entry, only_own, WRITTEN).landed == KEEPS.fields
    assert landing(entry, only_effect, WRITTEN).landed == frozenset(ON_30)


def test_an_own_write_is_not_added_to_an_effect_on_the_same_vlan() -> None:
    assert with_own_write(OWN, KEEPS, ENTRY) is None


def on_edge(settings: str = "") -> Edit:
    return lambda files: edit(
        files, SPOKE_2_FILE, GUEST, GUEST.replace("}", f"{settings}}}")
    )


def taken_over(settings: str = "") -> Edit:
    def change(files: Path) -> None:
        edit(files, SPOKE_2_FILE, GUEST, "")
        vlan = f"{{address: 10.2.20.1/25, advertise: false{settings}}}"
        append(files, f"overrides:\n  vlans:\n    20: {vlan}\n")

    return change


def local(files: Path) -> None:
    vlan = f"{{name: cams, address: 10.2.40.1/26, advertise: true{POOL}}}"
    append(files, f"local_vlans:\n  40: {vlan}\n")


def on_profile(old: str, new: str) -> Edit:
    return lambda files: edit(files, SPOKE_FILE, old, new)


def guest(old: str, new: str) -> Edit:
    return on_profile(GUEST_VLAN, GUEST_VLAN.replace(old, new))


def add_40(addressing: str) -> Edit:
    vlan = GUEST_VLAN.replace("20:", "40:").replace("guest", "lab")
    vlan = vlan.replace("per_edge", addressing)
    return on_profile("models:\n", f"{vlan}models:\n")


def voice(addressing: str) -> Edit:
    return on_profile("mode: shared, address: 172.16.30.1/24", f"mode: {addressing}")


def each(*edits: Edit) -> Edit:
    def change(files: Path) -> None:
        for one in edits:
            one(files)

    return change


def nothing(files: Path) -> None:
    del files


def trade_guest_and_voice(files: Path) -> None:
    trade_vlans(files, 20, 30, SPOKE_FILE)


POOL: Final = ", pool: {start: 10, size: 20}"
RESERVED: Final = ", pool: {start: 20, size: 30, reserved: 5}"
ONLY_RESERVED: Final = ", pool: {start: 13, size: 242, reserved: 5}"
FIXED: Final = ", fixed: [{mac: '00:00:5e:00:53:01', address: 10.2.20.9}]"
SERVER: Final = "{mode: server, lease: 4h}"
SHARE: Final = guest("per_edge", SHARED_20)
LEASE: Final = guest("4h", "1h")
RENAME: Final = guest("guest", "visitors")
KIOSK: Final = (
    "  20:\n    name: kiosk\n    segment: Global Segment\n"
    "    addressing: {mode: per_edge}\n    advertise: false\n"
)
ON_VOICE: Final = on_profile(
    "GE1: {mode: access, vlan: 10}", "GE1: {mode: access, vlan: 30}"
)


class Effect(NamedTuple):
    before: Leaves
    after: Leaves
    worked_out: Leaves
    held: frozenset[FieldPath]


async def seen_in(fake: FakeVco, docs: Documents) -> Seen:
    return read_snapshot(await snapshot_of(fake, docs))


def effect(before: Seen, after: Seen) -> Effect:
    edge = observed_flat(before[SPOKE_2]).leaves
    was, now = (observed_flat(seen[SPOKE]).leaves for seen in (before, after))
    return Effect(
        edge,
        observed_flat(after[SPOKE_2]).leaves,
        edge_after(edge, was, now),
        frozenset(after[SPOKE_2].held),
    )


async def profile_written(fake: FakeVco, files: Path, change: Edit) -> Effect:
    docs = load(files)
    snapshot = await snapshot_of(fake, docs)
    change(files)
    wanted = load_documents(files).profiles[SPOKE.name]
    context = Desired.of(snapshot, version="v", comment_stamp=None)
    stored = snapshot.profiles[SPOKE.name]
    wire = put_source(stored, "deviceSettings", wanted, context)
    module, data, refs = module_payload(wire, "deviceSettings")
    update = {"data": data, "refs": refs}
    assert "result" in rpc(fake, UPDATE, {"id": module, "_update": update})
    return effect(read_snapshot(snapshot), await seen_in(fake, docs))


@pytest.mark.parametrize(
    ("edge", "change"),
    [
        pytest.param(taken_over(POOL), remove_guest_vlan, id="taken over, removed"),
        pytest.param(taken_over(FIXED), remove_guest_vlan, id="taken, fixed, removed"),
        pytest.param(local, add_40("per_edge"), id="local, profile gets it"),
        pytest.param(on_edge(POOL), remove_guest_vlan, id="address, removed"),
        pytest.param(on_edge(FIXED), SHARE, id="address, made shared"),
        pytest.param(nothing, voice("per_edge"), id="made per edge"),
        pytest.param(
            nothing, voice("per_edge, prefix_length: 25"), id="per edge, longer prefix"
        ),
        pytest.param(on_edge(FIXED), guest(SERVER, "{mode: 'off'}"), id="DHCP off"),
        pytest.param(
            on_edge(FIXED),
            guest(SERVER, "{mode: relay, servers: [10.0.0.67]}"),
            id="DHCP relayed",
        ),
        pytest.param(on_edge(RESERVED), voice("per_edge"), id="reserved, other VLAN"),
        pytest.param(
            taken_over(),
            each(
                remove_guest_vlan,
                voice("per_edge"),
                add_40("per_edge"),
                on_profile("name: corp", "name: hq"),
            ),
            id="several at once",
        ),
        pytest.param(on_edge(FIXED), trade_guest_and_voice, id="settings traded"),
    ],
)
async def test_the_edge_has_what_is_worked_out(
    tmp_path: Path, edge: Edit, change: Edit
) -> None:
    fake, _, files = await applied(tmp_path, edge)
    found = await profile_written(fake, files, change)
    assert found.held == frozenset()
    assert found.after != found.before
    assert found.worked_out == found.after


@pytest.mark.parametrize(
    ("edge", "change"),
    [
        pytest.param(on_edge(FIXED + POOL), RENAME, id="address, renamed"),
        pytest.param(on_edge(FIXED + POOL), LEASE, id="address, lease"),
        pytest.param(
            on_edge(FIXED + POOL),
            guest("per_edge", "per_edge, prefix_length: 25"),
            id="address, prefix length",
        ),
        pytest.param(
            on_edge(FIXED + POOL),
            on_profile(GUEST_VLAN, KIOSK),
            id="address, removed and added under another name",
        ),
        pytest.param(on_edge(), voice("shared, address: 172.16.31.1/24"), id="shared"),
        pytest.param(on_edge(), add_40("per_edge"), id="added per edge"),
        pytest.param(on_edge(), add_40("shared, address: 172.16.40.1/24"), id="added"),
        pytest.param(taken_over(POOL), RENAME, id="taken over, renamed"),
        pytest.param(
            taken_over(FIXED), guest(SERVER, "{mode: 'off'}"), id="taken, off"
        ),
        pytest.param(taken_over(RESERVED), LEASE, id="taken over, lease"),
        pytest.param(local, on_profile(GUEST_VLAN, KIOSK), id="local, others change"),
        pytest.param(local, guest("guest", "cams"), id="local, its name given"),
        pytest.param(on_edge(RESERVED), LEASE, id="reserved count, lease"),
        pytest.param(on_edge(ONLY_RESERVED), LEASE, id="only a reserved count, lease"),
        pytest.param(on_edge(RESERVED), ON_VOICE, id="reserved count, port"),
    ],
)
async def test_the_edge_keeps_what_it_has(
    tmp_path: Path, edge: Edit, change: Edit
) -> None:
    fake, _, files = await applied(tmp_path, edge)
    found = await profile_written(fake, files, change)
    assert found.held == frozenset()
    assert found.worked_out == found.after == found.before


@pytest.mark.parametrize("edge", [on_edge(), taken_over()])
async def test_a_vlan_moves_to_another_segment(tmp_path: Path, edge: Edit) -> None:
    fake, state, files = await applied(tmp_path, edge)
    add_branch_segment(fake, state)
    found = await profile_written(fake, files, guest("Global Segment", "Branch"))
    assert found.held == frozenset()
    assert found.worked_out == found.after == found.before


async def test_a_take_over_in_another_segment_keeps_it_as_a_local_vlan(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, taken_over())
    add_branch_segment(fake, state)
    spoke_2_vlan(fake, state, 20)["segmentId"] = 1
    found = await profile_written(fake, files, remove_guest_vlan)
    assert found.worked_out == found.after
    assert found.after["local_vlans", "20", "segment"] == "Branch"


def row_without_ports(row: Row) -> Row:
    return {key: value for key, value in row.items() if key != "interfaces"}


@pytest.mark.parametrize(
    ("edge", "change", "vlan_id", "renamed"),
    [
        (taken_over(FIXED), SHARE, 20, {}),
        (local, add_40("shared, address: 172.16.40.1/24"), 40, {"name": "lab"}),
    ],
    ids=["made shared", "added shared"],
)
async def test_a_take_over_of_a_shared_vlan_is_worked_out_though_not_read(
    tmp_path: Path, edge: Edit, change: Edit, vlan_id: int, renamed: Row
) -> None:
    fake, state, files = await applied(tmp_path, edge)
    stored = row_without_ports(spoke_2_vlan(fake, state, vlan_id)) | renamed
    found = await profile_written(fake, files, change)
    at = ("overrides", "vlans", str(vlan_id))
    assert row_without_ports(spoke_2_vlan(fake, state, vlan_id)) == stored
    assert found.held == {at}
    taken = under(found.worked_out, [at])
    assert taken
    assert found.worked_out == {**found.after, **taken}


async def test_fixed_ips_that_only_the_write_shows_are_not_worked_out(
    tmp_path: Path,
) -> None:
    off = guest(SERVER, "{mode: 'off'}")
    fake, state, files = await applied(tmp_path, off)
    spoke_2_vlan(fake, state, 20)["fixedIp"] = [
        {"macAddress": "00:00:5e:00:53:01", "lanIp": "10.2.20.9", "description": ""}
    ]
    found = await profile_written(fake, files, on_profile("{mode: 'off'}", SERVER))
    fixed = ("vlans", "20", "fixed")
    assert found.after[fixed] != []
    assert found.worked_out == found.before == {**found.after, fixed: []}


async def test_a_run_that_stops_after_the_profile_leaves_what_is_worked_out(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, on_edge(FIXED))
    before = await seen_in(fake, load(files))
    trade_vlans(files, 20, 30, SPOKE_FILE, *SPOKE_EDGE_FILES)
    since = len(fake.calls)
    assert not (await run(fake, load(files), state, limit=1)).ok
    assert writes(fake, since) == [UPDATE]
    found = effect(before, await seen_in(fake, load(files)))
    assert found.worked_out == found.after != found.before
