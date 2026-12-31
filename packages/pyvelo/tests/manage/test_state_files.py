import json
import os
import re
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import date
from functools import cached_property
from itertools import takewhile
from pathlib import Path
from typing import Final

import pytest
from lab_vco import LOGICAL_ID
from pyvelo.core.json import Json
from pyvelo.manage import state_files
from pyvelo.manage.flatten import Leaves, parse_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import (
    EMPTY,
    Building,
    Completion,
    ModuleKey,
    Sending,
    State,
    StateError,
    StateSaveError,
)
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from pyvelo.manage.state_text import (
    BadLineError,
    json_text,
    key_text,
    leaves_of,
    leaves_text,
    sending_of,
)
from schedule_helpers import GROUP, HUB, SPOKE, SPOKE_2
from state_helpers import (
    HELD_EDGE,
    NEW,
    ON,
    STEP,
    Act,
    assigned,
    contents,
    fill,
    flat,
    hold,
    needs_permissions,
    owned,
    stopped_before,
    stops_of,
    stored,
    unfinished,
)

VALUES: Final = flat({("a",): 1})
SPOKE_FILE: Final = "lab/resources/profiles/ut1-spoke.yaml"
SPOKE_2_FILE: Final = "lab/resources/edges/ut1-spoke-2.yaml"


def opened(root: Path) -> State:
    with opened_store(root, "lab") as store:
        return store.state


READERS: Final[Mapping[str, Callable[[Path], State]]] = {
    "read": stored,
    "opened": opened,
}


def written(root: Path, *acts: Act) -> None:
    with opened_store(root, "lab") as store:
        for act in acts:
            act(assigned(store))


def disk_error(*_: object) -> None:
    raise OSError("disk")


def recorded(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.record(SPOKE, VALUES)
    store.set_completed(ModuleKey(SPOKE, "QOS"), ON)


def building(store: Store) -> None:
    store.set_id(SPOKE, 1)
    store.write_building(SPOKE, STEP)


def rename(store: Store) -> None:
    store.rename(SPOKE, NEW, {})


@dataclass(frozen=True)
class StopCase:
    name: str
    prepare: Act
    act: Act

    @cached_property
    def before(self) -> State:
        store = assigned(Store())
        self.prepare(store)
        return store.state

    @cached_property
    def after(self) -> State:
        store = Store(self.before)
        self.act(store)
        return store.state


STOPS: Final = (
    StopCase("rename recorded", recorded, rename),
    StopCase("rename while building", building, rename),
    StopCase(
        "rename with two referrers",
        fill,
        lambda s: s.rename(
            SPOKE, NEW, {HUB: flat({("b",): 1}), HELD_EDGE: flat({("b",): 2})}
        ),
    ),
    StopCase(
        "write_building with a new reading and marker",
        building,
        lambda s: s.write_building(
            SPOKE, Building({("b",): 1}, Sending(frozenset({("b",)}), {("b",): 2}))
        ),
    ),
    StopCase(
        "write_building clearing the marker",
        building,
        lambda s: s.write_building(SPOKE, Building({("a",): 2})),
    ),
    StopCase("record ending a building", building, lambda s: s.record(SPOKE, VALUES)),
    StopCase("forget", fill, lambda s: s.forget(SPOKE)),
    StopCase("set_pending", hold, lambda s: s.set_pending(GROUP)),
    StopCase("set_id", lambda s: s.set_pending(GROUP), lambda s: s.set_id(GROUP, 7)),
    StopCase("claim", lambda s: s.set_pending(GROUP), lambda s: s.claim(GROUP, 7)),
    StopCase(
        "set_completed",
        recorded,
        lambda s: s.set_completed(ModuleKey(SPOKE, "firewall"), ON),
    ),
    StopCase("set_applied", recorded, lambda s: s.set_applied("abc")),
)


@pytest.mark.parametrize("case", STOPS, ids=lambda c: c.name)
def test_a_stop_leaves_the_state_before_or_after(
    tmp_path: Path, case: StopCase
) -> None:
    states = stops_of(case.act, case.prepare, tmp_path)
    assert states
    assert all(s in (case.before, case.after) for s in states)


def stop_a_rename(root: Path) -> None:
    written(root, recorded)
    with pytest.raises(KeyboardInterrupt), stopped_before(2):
        written(root, rename)


RENAMED: Final = owned(
    State(None, {NEW: 1}, frozenset(), {NEW: VALUES}, {}, {ModuleKey(NEW, "QOS"): ON})
)


def test_a_stopped_rename_is_finished_by_the_next_run(tmp_path: Path) -> None:
    stop_a_rename(tmp_path)
    assert "lab/saving.json" in contents(tmp_path)
    assert opened(tmp_path) == RENAMED
    assert [*contents(tmp_path)] == [
        "lab/completed.yaml",
        "lab/enterprise.yaml",
        "lab/ids.yaml",
        "lab/resources/profiles/ut1-new.yaml",
        "lab/run.lock",
    ]


@pytest.mark.parametrize("operation", range(1, 6))
def test_finishing_a_save_can_be_stopped_too(tmp_path: Path, operation: int) -> None:
    stop_a_rename(tmp_path)
    with pytest.raises(KeyboardInterrupt), stopped_before(operation):
        _ = opened(tmp_path)
    assert stored(tmp_path) == RENAMED
    assert opened(tmp_path) == RENAMED


def test_a_stopped_first_save_is_finished(tmp_path: Path) -> None:
    journal = {
        "files": {
            "applied.yaml": None,
            "enterprise.yaml": f"logical_id: {LOGICAL_ID}\n",
            "ids.yaml": "Profile ut1-spoke: 1\n",
        }
    }
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab/saving.json").write_text(json.dumps(journal))
    held = owned(State(None, {SPOKE: 1}, frozenset(), {}, {}))
    assert stored(tmp_path) == held
    assert opened(tmp_path) == held
    assert [*contents(tmp_path)] == [
        "lab/enterprise.yaml",
        "lab/ids.yaml",
        "lab/run.lock",
    ]


def test_a_claim_alone_writes_no_file(tmp_path: Path) -> None:
    written(tmp_path, lambda _: None)
    assert [*contents(tmp_path)] == ["lab/run.lock"]


def test_a_first_save_is_whole_with_its_enterprise_or_absent(tmp_path: Path) -> None:
    states = stops_of(lambda s: s.set_pending(GROUP), lambda _: None, tmp_path)
    whole = owned(State(None, {}, frozenset({GROUP}), {}, {}))
    assert states == [EMPTY, *[whole] * (len(states) - 1)]
    assert len(states) > 1


@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_state_with_no_enterprise_file_is_refused(
    tmp_path: Path, read: Callable[[Path], State]
) -> None:
    written(tmp_path, recorded)
    (tmp_path / "lab/enterprise.yaml").unlink()
    message = (
        "lab/enterprise.yaml is missing, so this state cannot be checked against the"
        " enterprise; restore that file from a backup or version control"
    )
    with pytest.raises(StateError, match=f"^{re.escape(message)}$"):
        _ = read(tmp_path)


def finish_a_first_record(root: Path, stop: int) -> list[str]:
    written(root, building)
    with pytest.raises(KeyboardInterrupt), stopped_before(stop):
        written(root, lambda s: s.record(SPOKE, VALUES))
    with disk_operations(root) as calls:
        assert opened(root).previous == {SPOKE: VALUES}
    return calls


def test_a_journal_a_stop_left_is_synced_before_any_change(tmp_path: Path) -> None:
    calls = finish_a_first_record(tmp_path, 2)
    synced = takewhile(lambda call: call.startswith("sync"), calls)
    assert sorted(synced) == ["sync ./", "sync lab/"]


def test_folders_a_stop_left_are_synced_then_its_temporary_files_go(
    tmp_path: Path,
) -> None:
    calls = finish_a_first_record(tmp_path, 5)
    assert sorted(calls[:4]) == [
        "sync ./",
        "sync lab/",
        "sync lab/resources/",
        "sync lab/resources/profiles/",
    ]
    assert calls[4].startswith("unlink .tmp-")


def test_folders_made_while_finishing_are_synced_before_the_journal_goes(
    tmp_path: Path,
) -> None:
    calls = finish_a_first_record(tmp_path, 2)
    made = calls.index("mkdir lab/resources/")
    assert calls[made : made + 4] == [
        "mkdir lab/resources/",
        "sync lab/",
        "mkdir lab/resources/profiles/",
        "sync lab/resources/",
    ]
    assert made + 4 < calls.index("unlink saving.json")


def test_a_disk_error_while_finishing_a_save_is_a_failed_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stop_a_rename(tmp_path)
    monkeypatch.setattr(os, "replace", disk_error)
    with pytest.raises(StateSaveError, match="disk"):
        _ = opened(tmp_path)
    assert stored(tmp_path) == RENAMED


def test_reading_leaves_a_stopped_save_alone(tmp_path: Path) -> None:
    stop_a_rename(tmp_path)
    (tmp_path / "lab/.tmp-x").write_text("a")
    before = contents(tmp_path)
    assert stored(tmp_path) == RENAMED
    assert contents(tmp_path) == before


def test_a_rename_of_case_only_keeps_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    replace, unlink = os.replace, Path.unlink

    def on_disk(path: Path) -> Path:
        if not path.parent.is_dir():
            return path
        same = (p for p in path.parent.iterdir() if p.name.lower() == path.name.lower())
        return next(same, path)

    def unlink_any_case(self: Path, *, missing_ok: bool = False) -> None:
        unlink(on_disk(self), missing_ok=missing_ok)

    monkeypatch.setattr(os, "replace", lambda a, b: replace(a, on_disk(Path(b))))
    monkeypatch.setattr(Path, "unlink", unlink_any_case)
    old, new = ResourceKey("Profile", "Spoke"), ResourceKey("Profile", "spoke")
    written(
        tmp_path,
        lambda s: s.set_id(old, 1),
        lambda s: s.record(old, VALUES),
        lambda s: s.rename(old, new, {}),
    )
    assert stored(tmp_path) == owned(
        State(None, {new: 1}, frozenset(), {new: VALUES}, {})
    )


MALFORMED_JOURNALS: Final = (
    "{",
    "[]",
    "{}",
    '{"files": []}',
    '{"files": {"ids.yaml": 1}}',
    '{"files": {"../ids.yaml": null}}',
    '{"files": {"resources/../../ids.yaml": "a: 1"}}',
    '{"files": {"/ids.yaml": null}}',
    '{"files": {"": null}}',
)


@pytest.mark.parametrize("text", MALFORMED_JOURNALS)
@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_malformed_journal_is_refused(
    tmp_path: Path, read: Callable[[Path], State], text: str
) -> None:
    written(tmp_path, recorded)
    (tmp_path / "lab/saving.json").write_text(text)
    (tmp_path / "ids.yaml").write_text("outside")
    before = contents(tmp_path)
    with pytest.raises(StateError, match=r"lab/saving\.json"):
        _ = read(tmp_path)
    assert contents(tmp_path) == before


def test_layout(tmp_path: Path) -> None:
    written(
        tmp_path,
        lambda s: s.set_pending(SPOKE),
        lambda s: s.set_id(GROUP, 90001),
        lambda s: s.set_id(HELD_EDGE, 8),
        lambda s: s.record(SPOKE, VALUES),
        lambda s: s.record(GROUP, VALUES),
        lambda s: s.write_building(HELD_EDGE, STEP),
        lambda s: s.set_applied("abc"),
    )
    assert {name: text.decode() for name, (text, _) in contents(tmp_path).items()} == {
        "lab/applied.yaml": 'commit: "abc"\n',
        "lab/building/edges/ut1-spoke-2.yaml": "a: 1\n",
        "lab/enterprise.yaml": f"logical_id: {LOGICAL_ID}\n",
        "lab/ids.yaml": (
            "AddressGroup ut1-dc-servers: 90001\n"
            "Profile ut1-spoke: pending\n"
            "Edge ut1-spoke-2: 8 unfinished\n"
        ),
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml": "a: 1\n",
        SPOKE_FILE: "a: 1\n",
        "lab/run.lock": "",
        "lab/sending/edges/ut1-spoke-2.yaml": 'fields: ["a"]\nleaves: {"a": 2}\n',
    }


def test_a_resource_file_is_one_sorted_line_per_leaf(tmp_path: Path) -> None:
    address = ("vlans", "10", "address")
    written(
        tmp_path,
        lambda s: s.set_id(SPOKE, 1),
        lambda s: s.record(SPOKE, flat({("zone",): "z", address: "10.1.10.1/24"})),
    )
    text = (tmp_path / SPOKE_FILE).read_text()
    assert text == 'vlans.10.address: "10.1.10.1/24"\nzone: "z"\n'


def test_forgetting_everything_leaves_only_the_enterprise(tmp_path: Path) -> None:
    written(tmp_path, fill, *(lambda s, k=k: s.forget(k) for k in (SPOKE, HUB)))
    assert "lab/completed.yaml" not in contents(tmp_path)
    written(tmp_path, lambda s: s.forget(HELD_EDGE))
    assert [*contents(tmp_path)] == ["lab/enterprise.yaml", "lab/run.lock"]


def test_completed_modules_are_one_sorted_line_each(tmp_path: Path) -> None:
    hub = ResourceKey("Profile", "ut1 hub")
    completed = {
        ModuleKey(SPOKE, "deviceSettings"): ON._replace(
            fill_captured=date(2026, 12, 18)
        ),
        ModuleKey(SPOKE, "QOS"): ON,
        ModuleKey(hub, "QOS"): Completion("7.0: x #1", ON.on, None),
    }
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(SPOKE, 1)
        store.set_id(hub, 2)
        for key, completion in completed.items():
            store.set_completed(key, completion)
    assert (tmp_path / "lab/completed.yaml").read_text() == (
        'Profile ut1 hub QOS: "7.0: x #1 2026-12-16"\n'
        "Profile ut1-spoke QOS: 7.0.1.2 2026-12-16\n"
        "Profile ut1-spoke deviceSettings: 7.0.1.2 2026-12-16 fill 2026-12-18\n"
    )
    assert stored(tmp_path).completed == completed


@pytest.mark.parametrize(
    "text", ["a\x85b", "\x7f", "\x80", "\u2028", "\u2029", "yes", "1", "\U0001f600"]
)
def test_odd_characters_are_read_back(tmp_path: Path, text: str) -> None:
    values = flat({("seg", text): text, ("list",): [text, {text: 1}]})
    step = Building(values.leaves, Sending(frozenset({("seg", text)}), values.leaves))
    written(
        tmp_path,
        lambda s: s.set_id(SPOKE, 1),
        lambda s: s.record(SPOKE, values),
        lambda s: s.write_building(SPOKE, step),
    )
    held = owned(State(None, {SPOKE: 1}, frozenset(), {SPOKE: values}, {SPOKE: step}))
    assert stored(tmp_path) == held
    with pytest.raises(KeyboardInterrupt), stopped_before(2):
        written(tmp_path, rename)
    assert stored(tmp_path) == owned(
        State(None, {NEW: 1}, frozenset(), {NEW: values}, {NEW: step})
    )


def test_a_name_ending_in_sending_has_its_own_files(tmp_path: Path) -> None:
    odd, plain = ResourceKey("Profile", "x.sending"), ResourceKey("Profile", "x")
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(odd, 1)
        store.set_id(plain, 2)
        store.write_building(odd, STEP)
        store.write_building(plain, Building({("b",): 2}))
    assert stored(tmp_path).building == {odd: STEP, plain: Building({("b",): 2})}


def test_reading_a_missing_folder_is_empty_and_creates_nothing(tmp_path: Path) -> None:
    assert stored(tmp_path) == EMPTY
    assert [*tmp_path.iterdir()] == []


def test_a_folder_opened_and_not_written_is_empty(tmp_path: Path) -> None:
    assert opened(tmp_path) == EMPTY
    assert [*contents(tmp_path)] == ["lab/run.lock"]
    assert stored(tmp_path) == EMPTY


def test_opening_syncs_the_folder_a_stop_left(tmp_path: Path) -> None:
    (tmp_path / "lab").mkdir()
    with disk_operations(tmp_path) as calls:
        _ = opened(tmp_path)
    assert calls[0] == "sync ./"


def test_each_new_folder_is_synced_before_the_next_is_made(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    with disk_operations(tmp_path) as calls:
        _ = opened(tmp_path / "a/state")
    assert calls[:5] == [
        "sync ./",
        "mkdir a/state/",
        "sync a/",
        "mkdir a/state/lab/",
        "sync a/state/",
    ]


@needs_permissions
def test_a_new_state_folder_may_lie_below_one_that_cannot_be_read(
    tmp_path: Path,
) -> None:
    outer = tmp_path / "outer"
    (outer / "a").mkdir(parents=True)
    outer.chmod(0o100)
    try:
        assert opened(outer / "a/state") == EMPTY
    finally:
        outer.chmod(0o700)


REFUSED_FILES: Final = (
    (
        "ids.yaml",
        "Profile ut1-spoke: soon\n",
        ":1: expected an ID, an ID marked unfinished or claimed, or pending",
    ),
    (
        "ids.yaml",
        "Edge a: false\n",
        ":1: expected an ID, an ID marked unfinished or claimed, or pending",
    ),
    ("ids.yaml", "Edge a: 5 soon\n", ":1: expected an ID, an ID marked unfinished"),
    ("ids.yaml", "Edge a: claimed\n", ":1: expected an ID, an ID marked"),
    ("ids.yaml", "Edge a: pending unfinished\n", ":1: expected an ID, an ID marked"),
    ("ids.yaml", "Profile: 5\n", ":1: expected a kind and a name"),
    ("ids.yaml", "Edge b: 5\nProfile a: 7\nProfile b: 7\n", ":3: 7 is already the ID"),
    ("enterprise.yaml", "logical_id: lab\n", ":1: expected a logical ID"),
    ("enterprise.yaml", "logical_id: 5\n", ":1: expected a logical ID"),
    ("enterprise.yaml", "name: lab\n", ": expected a logical ID"),
    ("applied.yaml", "- x\n", ": expected one 'name: value' line"),
    ("applied.yaml", "commit: 5\n", ":1: expected a commit string"),
    ("resources/profiles/ut1-spoke.yaml", "a: 1\nb: [\n", ":line 3"),
    ("resources/profiles/ut1-spoke.yaml", "a: 1\nnot a path: 1\n", ":2: not a field"),
    ("resources/edges/ut1-other.yaml", "a: 1\n", ": no ID line"),
    ("resources/profiles/ut1%2Dspoke.yaml", "a: 1\n", ": no ID line"),
    ("building/edges/ut1-other.yaml", "a: 1\n", ": no ID line"),
    ("sending/edges/ut1-other.yaml", "fields: []\nleaves: {}\n", ": no ID line"),
    ("sending/profiles/ut1-spoke.yaml", "leaves: {}\n", ": expected fields and leaves"),
    (
        "sending/profiles/ut1-spoke.yaml",
        "fields: [5]\nleaves: {}\n",
        ": expected field paths as strings",
    ),
    (
        "completed.yaml",
        (
            "Profile ut1-spoke QOS: 7.0.1.2 2026-12-16\n"
            "Profile ut1-other QOS: 7.0.1.2 2026-12-16\n"
        ),
        ":2: no ID line",
    ),
    ("completed.yaml", "Profile ut1-spoke WAN: 7.0.1.2 2026-12-16\n", ":1: expected"),
    ("completed.yaml", "Gadget ut1-spoke QOS: 7.0.1.2 2026-12-16\n", ":1: unknown"),
    ("completed.yaml", "Edge ut1-edge QOS: 7.0.1.2 2026-12-16\n", ":1: expected a pro"),
    ("completed.yaml", "Profile ut1-spoke QOS: 7.0.1.2\n", ":1: expected a release"),
    ("completed.yaml", "Profile ut1-spoke QOS: 2026-12-16\n", ":1: expected a release"),
)


@pytest.mark.parametrize(("name", "text", "reason"), REFUSED_FILES)
@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_refused_file_is_named(
    tmp_path: Path, read: Callable[[Path], State], name: str, text: str, reason: str
) -> None:
    written(tmp_path, recorded)
    path = tmp_path / "lab" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    with pytest.raises(StateError, match=re.escape(f"lab/{name}{reason}")):
        _ = read(tmp_path)


VLANS_BY_NAME: Final[tuple[tuple[str, Json], ...]] = (
    ("vlans.guest.segment", "Global Segment"),
    ("local_vlans.cams.advertise", True),
    ("overrides.vlans.guest.address", "10.1.20.1/25"),
    ('vlans["my: lab"].segment', "Global Segment"),
    ('vlans["100"].address', "10.0.0.1/24"),
    ('local_vlans["100"].advertise', True),
    ('overrides.vlans["100"].fixed', []),
    ("vlans.100.vlan_id", 100),
    ("local_vlans.100.vlan_id", 100),
    ("overrides.vlans.100.vlan_id", 100),
    ("models.edge6X0.interfaces.GE1", {"mode": "access", "vlan": "corp"}),
    (
        "models.edge6X0.interfaces.GE2",
        {"mode": "trunk", "untagged": "drop", "vlans": ["100"]},
    ),
    (
        "models.edge6X0.interfaces.GE2",
        {"mode": "trunk", "untagged": "corp", "vlans": []},
    ),
    ("models.edge6X0.interfaces.GE1", {"mode": "access", "vlan": "drop"}),
    (
        "models.edge6X0.interfaces.GE2",
        {"mode": "trunk", "untagged": "drop", "vlans": ["drop"]},
    ),
    ("overrides.interfaces.GE1.vlan", "voice"),
    ("overrides.interfaces.GE1.vlan", "drop"),
    ("overrides.interfaces.GE2.untagged", "corp"),
    ("overrides.interfaces.GE2.vlans.corp", True),
    ('overrides.interfaces.GE2.vlans["100"]', True),
)
BY_NAME: Final = "recorded with VLAN names as keys, which this version does not read"


def two_recorded(store: Store) -> None:
    recorded(store)
    store.set_id(SPOKE_2, 2)
    store.record(SPOKE_2, VALUES)


@pytest.mark.parametrize("file", [SPOKE_FILE, SPOKE_2_FILE], ids=["profile", "edge"])
@pytest.mark.parametrize(("line", "value"), VLANS_BY_NAME)
def test_a_line_that_records_vlans_by_name_is_refused(
    tmp_path: Path, line: str, value: Json, file: str
) -> None:
    message = f"{line}: {BY_NAME}"
    with pytest.raises(BadLineError, match=f"^{re.escape(message)}$"):
        _ = leaves_of({line: value})
    with pytest.raises(BadLineError, match=f"^{re.escape(message)}$"):
        _ = sending_of({"fields": [], "leaves": {line: value}})
    written(tmp_path, two_recorded)
    text = f"a: 1\n{key_text(line)}: {json_text(value)}\n"
    _ = (tmp_path / file).write_text(text)
    with pytest.raises(StateError, match=f"^{re.escape(f'{file}:2: {message}')}$"):
        _ = stored(tmp_path)


BY_NAME_LINE: Final = 'vlans.guest.segment: "Global Segment"\n'
SAVED_BY_NAME: Final[Mapping[str, tuple[str, str]]] = {
    "building/profiles/ut1-spoke.yaml": (
        BY_NAME_LINE,
        "building/profiles/ut1-spoke.yaml:1",
    ),
    "sending/profiles/ut1-spoke.yaml": (
        'fields: []\nleaves: {"vlans.guest.segment": "Global Segment"}\n',
        "sending/profiles/ut1-spoke.yaml",
    ),
    "saving.json": (
        json.dumps({"files": {"building/profiles/ut1-spoke.yaml": BY_NAME_LINE}}),
        "building/profiles/ut1-spoke.yaml:1",
    ),
}


@pytest.mark.parametrize("name", SAVED_BY_NAME)
@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_state_in_flight_that_records_vlans_by_name_is_refused(
    tmp_path: Path, read: Callable[[Path], State], name: str
) -> None:
    text, shown = SAVED_BY_NAME[name]
    written(tmp_path, building)
    _ = (tmp_path / "lab" / name).write_text(text)
    before = contents(tmp_path)
    message = f"lab/{shown}: vlans.guest.segment: {BY_NAME}"
    with pytest.raises(StateError, match=f"^{re.escape(message)}$"):
        _ = read(tmp_path)
    assert contents(tmp_path) == before


@pytest.mark.parametrize("field", ["vlans.guest", 'local_vlans["100"].address'])
def test_a_step_in_flight_with_a_field_of_a_vlan_by_name_is_refused(field: str) -> None:
    with pytest.raises(BadLineError, match=f"^{re.escape(f'{field}: {BY_NAME}')}$"):
        _ = sending_of({"fields": [field], "leaves": {}})


VLANS_BY_ID: Final[Mapping[str, Json]] = {
    "vlans.10.address": "10.1.10.1/24",
    "vlans.10.name": "corp",
    "local_vlans.40.name": "cams",
    "overrides.vlans.20.advertise": True,
    "models.edge6X0.interfaces.GE1": {"mode": "access", "vlan": 10},
    "models.edge6X0.interfaces.GE2": {
        "mode": "trunk",
        "untagged": "drop",
        "vlans": [10, 20],
    },
    "models.edge6X0.interfaces.GE3": {"mode": "wan", "description": "corp"},
    "overrides.interfaces.GE1.vlan": 30,
    "overrides.interfaces.GE2.untagged": "drop",
    "overrides.interfaces.GE2.vlans.10": True,
    "overrides.interfaces.GE3.untagged": 10,
    "wan_links.isp.vlan": 100,
}


def test_lines_that_record_vlans_by_id_are_read() -> None:
    leaves = {parse_path(line): value for line, value in VLANS_BY_ID.items()}
    assert leaves_of(VLANS_BY_ID) == leaves
    sending = sending_of({"fields": [*VLANS_BY_ID], "leaves": {**VLANS_BY_ID}})
    assert sending == Sending(frozenset(leaves), leaves)


@needs_permissions
def test_a_folder_that_cannot_be_listed_is_named(tmp_path: Path) -> None:
    written(tmp_path, recorded)
    folder = tmp_path / "lab/resources/profiles"
    folder.chmod(0)
    try:
        with pytest.raises(
            StateError, match=r"lab/resources/profiles: Permission denied"
        ):
            _ = stored(tmp_path)
    finally:
        folder.chmod(0o700)


def test_a_file_that_is_no_text_is_named(tmp_path: Path) -> None:
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab/ids.yaml").write_bytes(b"\xff")
    with pytest.raises(StateError, match=r"lab/ids\.yaml: "):
        _ = stored(tmp_path)


def test_a_failed_save_leaves_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    written(tmp_path, recorded)
    before = contents(tmp_path)

    monkeypatch.setattr(os, "replace", disk_error)
    with pytest.raises(StateSaveError, match="disk"):
        written(tmp_path, lambda s: s.record(SPOKE, flat({("a",): 2})))
    assert contents(tmp_path) == before


@contextmanager
def disk_operations(root: Path) -> Generator[list[str]]:
    calls: list[str] = []
    replace, unlink, mkdir = os.replace, Path.unlink, os.mkdir

    def made(path: Path, mode: int) -> None:
        mkdir(path, mode)
        calls.append(f"mkdir {path.relative_to(root)}/")

    def replaced(source: str, target: Path) -> None:
        calls.append(f"replace {target.name}")
        replace(source, target)

    def unlinked(self: Path, *, missing_ok: bool = False) -> None:
        calls.append(f"unlink {self.name}")
        unlink(self, missing_ok=missing_ok)

    def synced(descriptor: int) -> None:
        status = os.fstat(descriptor)
        folders = (p for p in (root, *root.rglob("*")) if p.is_dir())
        same = (p for p in folders if p.stat().st_ino == status.st_ino)
        folder = next(same, None)
        calls.append(
            "sync file" if folder is None else f"sync {folder.relative_to(root)}/"
        )

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "mkdir", made)
        patch.setattr(os, "replace", replaced)
        patch.setattr(Path, "unlink", unlinked)
        patch.setattr(os, "fsync", synced)
        yield calls


def save_operations(root: Path, act: Act) -> list[str]:
    with opened_store(root, "lab") as store, disk_operations(root) as calls:
        act(store)
    return calls


def test_a_save_of_one_file_replaces_it_and_syncs_both_sides(tmp_path: Path) -> None:
    written(tmp_path, fill)
    assert save_operations(tmp_path, lambda s: s.set_applied("abc")) == [
        "sync file",
        "replace applied.yaml",
        "sync lab/",
    ]


def test_only_the_changed_file_of_a_step_is_written(tmp_path: Path) -> None:
    written(tmp_path, building)
    clear = Building(STEP.reading)
    assert save_operations(tmp_path, lambda s: s.write_building(SPOKE, clear)) == [
        "unlink ut1-spoke.yaml",
        "sync lab/sending/profiles/",
    ]


def test_a_save_writes_out_only_the_resources_it_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    written(tmp_path, fill)
    dumped: list[Leaves] = []

    def dump(leaves: Leaves) -> str:
        dumped.append(leaves)
        return leaves_text(leaves)

    monkeypatch.setattr(state_files, "leaves_text", dump)
    changed = flat({("a",): 2})
    written(
        tmp_path,
        lambda s: s.set_applied("abc"),
        lambda s: s.write_building(SPOKE, Building(changed.leaves)),
    )
    assert dumped == [changed.leaves, STEP.reading]


def test_a_save_of_several_files_removes_then_writes_within_its_journal(
    tmp_path: Path,
) -> None:
    written(tmp_path, recorded, lambda s: s.set_id(HUB, 2))
    assert save_operations(tmp_path, lambda s: s.forget(SPOKE)) == [
        "sync file",
        "replace saving.json",
        "sync lab/",
        "unlink completed.yaml",
        "sync lab/",
        "unlink ut1-spoke.yaml",
        "sync lab/resources/profiles/",
        "sync file",
        "replace ids.yaml",
        "sync lab/",
        "unlink saving.json",
        "sync lab/",
    ]


def test_a_first_save_syncs_the_folders_it_creates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.open
    folders: list[Path] = []

    def recording_open(path: str | Path, flags: int, *args: int) -> int:
        if flags == os.O_RDONLY:
            folders.append(Path(path))
        return real(path, flags, *args)

    monkeypatch.setattr(os, "open", recording_open)
    written(tmp_path, lambda s: s.set_applied("abc"))
    assert {tmp_path, tmp_path / "lab"} <= {*folders}


def test_a_temporary_file_left_by_a_stop_is_swept_on_opening(tmp_path: Path) -> None:
    written(tmp_path, recorded)
    leftover = tmp_path / "lab/resources/profiles/.tmp-x"
    leftover.write_text("a")
    _ = opened(tmp_path)
    assert not leftover.exists()


IDS_TEXT: Final = (
    "AddressGroup ut1-dc-servers: pending\n"
    "Profile ut1-hub: 2\n"
    "Profile ut1-spoke: 1 unfinished\n"
    "Edge ut1-spoke-2: 8 claimed\n"
)


def each_kind_of_line(store: Store) -> None:
    store.claim(HELD_EDGE, 8)
    store.set_id(SPOKE, 1)
    store.set_id(HUB, 2)
    store.record(HUB, VALUES)
    store.set_pending(GROUP)


def test_each_kind_of_id_line_reads_back_as_written(tmp_path: Path) -> None:
    written(tmp_path, each_kind_of_line)
    assert (tmp_path / "lab/ids.yaml").read_text() == IDS_TEXT
    ids = {HUB: 2, SPOKE: 1, HELD_EDGE: 8}
    held = State(None, ids, frozenset({GROUP}), {HUB: VALUES}, {})
    assert stored(tmp_path) == replace(
        unfinished(held, SPOKE, HELD_EDGE), claimed=frozenset({HELD_EDGE})
    )


@pytest.mark.parametrize("mark", ["unfinished", "claimed"])
@pytest.mark.parametrize("read", READERS.values(), ids=READERS)
def test_a_marked_line_for_a_resource_with_values_is_refused(
    tmp_path: Path, read: Callable[[Path], State], mark: str
) -> None:
    written(tmp_path, each_kind_of_line)
    ids = tmp_path / "lab/ids.yaml"
    _ = ids.write_text(IDS_TEXT.replace("ut1-hub: 2", f"ut1-hub: 2 {mark}"))
    message = "lab/ids.yaml:2: marked unfinished or claimed, but it has recorded values"
    with pytest.raises(StateError, match=f"^{re.escape(message)}$"):
        _ = read(tmp_path)
