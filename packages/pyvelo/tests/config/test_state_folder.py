import os
import stat
from datetime import date
from pathlib import Path
from typing import Final

import pytest
from pyvelo.config.flatten import FieldPath, Flat
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.state import (
    EMPTY,
    Building,
    Completion,
    ModuleKey,
    Sending,
    StateError,
    forget,
)
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from schedule_helpers import GROUP, SPOKE

EDGE = ResourceKey("Edge", "ut1-edge")
ON: Final = Completion("7.0.1.2", date(2026, 12, 16), None)
ADDRESS = ("vlans", "corp", "address")


def flat(leaves: dict[FieldPath, Json]) -> Flat:
    return Flat(leaves, frozenset())


def files(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_round_trip(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(GROUP, 90001)
    store.set_id(SPOKE, 7)
    store.set_id(EDGE, 8)
    store.set_pending(ResourceKey("Profile", "ut1-new"))
    store.write_resource(
        SPOKE,
        flat(
            {
                ("segments", GLOBAL_SEGMENT, "vpn"): {},
                ("emoji",): "\U0001f600",
                ("list",): [1, "a", None],
                ADDRESS: "10.1.10.1/24",
            }
        ),
    )
    store.write_resource(GROUP, flat({("prefixes",): ["10.0.0.0/8"]}))
    sending = Sending(frozenset({("a",), ("b", "c")}), {("b", "c"): 1, ("b", "d"): [2]})
    store.write_building(EDGE, Building({("name",): "x"}, sending))
    store.write_building(SPOKE, Building({}, Sending(frozenset({("a",)}), {})))
    store.set_applied("abc123")
    state = FolderStore(tmp_path, "lab").load()
    assert state.applied == "abc123"
    assert state.ids == {GROUP: 90001, SPOKE: 7, EDGE: 8}
    assert state.pending == {ResourceKey("Profile", "ut1-new")}
    assert state.previous[SPOKE].leaves[("segments", GLOBAL_SEGMENT, "vpn")] == {}
    assert state.previous[SPOKE].leaves[("emoji",)] == "\U0001f600"
    assert state.previous == {
        SPOKE: store.load().previous[SPOKE],
        GROUP: flat({("prefixes",): ["10.0.0.0/8"]}),
    }
    assert state.building == {
        EDGE: Building({("name",): "x"}, sending),
        SPOKE: Building({}, Sending(frozenset({("a",)}), {})),
    }
    assert state.engine_created == {GROUP, SPOKE, EDGE}


def test_layout(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_pending(SPOKE)
    store.set_id(GROUP, 90001)
    store.write_resource(SPOKE, flat({("a",): 1}))
    store.write_resource(GROUP, flat({("a",): 1}))
    store.write_building(EDGE, Building({("a",): 1}, Sending(frozenset(), {})))
    store.set_applied("abc")
    assert files(tmp_path) == [
        "lab/applied.yaml",
        "lab/building/edges/ut1-edge.yaml",
        "lab/ids.yaml",
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml",
        "lab/resources/profiles/ut1-spoke.yaml",
        "lab/sending/edges/ut1-edge.yaml",
    ]
    ids = (tmp_path / "lab/ids.yaml").read_text()
    assert ids == "AddressGroup ut1-dc-servers: 90001\nProfile ut1-spoke: pending\n"


def test_resource_file_is_one_sorted_line_per_leaf(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.write_resource(SPOKE, flat({("zone",): "z", ADDRESS: "10.1.10.1/24"}))
    text = (tmp_path / "lab/resources/profiles/ut1-spoke.yaml").read_text()
    assert text == 'vlans.corp.address: "10.1.10.1/24"\nzone: "z"\n'


def test_rewriting_the_same_content_changes_nothing(tmp_path: Path) -> None:
    FolderStore(tmp_path, "lab").write_resource(SPOKE, flat({("a",): 1}))
    again = FolderStore(tmp_path, "lab")
    again.write_resource(SPOKE, flat({("a",): 1}))
    again.set_pending(SPOKE)
    assert again.changes == 1
    other = FolderStore(tmp_path, "lab")
    other.write_resource(SPOKE, flat({("a",): 1}))
    other.set_pending(SPOKE)
    assert other.changes == 0


def test_drops_remove_files_and_lines(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 1)
    store.set_id(EDGE, 2)
    store.write_resource(SPOKE, flat({("a",): 1}))
    store.write_building(SPOKE, Building({}, Sending(frozenset(), {})))
    store.drop_id(SPOKE)
    store.drop_resource(SPOKE)
    store.drop_building(SPOKE)
    assert files(tmp_path) == ["lab/ids.yaml"]
    assert (tmp_path / "lab/ids.yaml").read_text() == "Edge ut1-edge: 2\n"
    store.drop_id(EDGE)
    assert files(tmp_path) == []


def test_a_failed_write_leaves_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.write_resource(SPOKE, flat({("a",): 1}))
    before = files(tmp_path)

    def fail(*_: object) -> None:
        raise OSError("disk")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk"):
        store.write_resource(SPOKE, flat({("a",): 2}))
    assert files(tmp_path) == before
    path = tmp_path / "lab/resources/profiles/ut1-spoke.yaml"
    assert path.read_text() == "a: 1\n"
    assert sorted(p.name for p in path.parent.iterdir()) == ["ut1-spoke.yaml"]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("ids.yaml", "Profile ut1-spoke: soon\n"),
        ("resources/profiles/ut1-spoke.yaml", "a: 1\nb: [\n"),
        ("resources/profiles/ut1-spoke.yaml", "not a path: 1\n"),
        ("applied.yaml", "- x\n"),
        ("applied.yaml", "commit: 5\n"),
        ("ids.yaml", "Edge a: false\n"),
        ("ids.yaml", "Profile: 5\n"),
        ("completed.yaml", "Profile ut1-spoke firewall: 7.0.1.2 2026-12-16\n"),
        ("completed.yaml", "Gadget ut1-spoke QOS: 7.0.1.2 2026-12-16\n"),
        ("completed.yaml", "Edge ut1-edge QOS: 7.0.1.2 2026-12-16\n"),
        ("completed.yaml", "Profile ut1-spoke QOS: 7.0.1.2\n"),
        ("completed.yaml", "Profile ut1-spoke QOS: 2026-12-16\n"),
    ],
)
def test_a_malformed_file_is_named(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / "lab" / name
    path.parent.mkdir(parents=True)
    path.write_text(text)
    with pytest.raises(StateError, match=name):
        FolderStore(tmp_path, "lab").load()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("leaves: {}\n", "expected fields and leaves"),
        ("fields: [5]\nleaves: {}\n", "expected field paths as strings"),
    ],
)
def test_a_malformed_sending_file_says_what_is_wrong(
    tmp_path: Path, text: str, message: str
) -> None:
    path = tmp_path / "lab/sending/profiles/ut1-spoke.yaml"
    path.parent.mkdir(parents=True)
    path.write_text(text)
    with pytest.raises(StateError, match=message):
        FolderStore(tmp_path, "lab").load()


def test_missing_folder_loads_empty(tmp_path: Path) -> None:
    assert FolderStore(tmp_path, "lab").load() == EMPTY


@pytest.mark.parametrize(
    "text", ["a\x85b", "\x7f", "\x80", "\u2028", "\u2029", "yes", "1"]
)
def test_odd_characters_round_trip_in_values_and_keys(
    tmp_path: Path, text: str
) -> None:
    store = FolderStore(tmp_path, "lab")
    leaves: dict[FieldPath, Json] = {("seg", text): text, ("list",): [text]}
    store.write_resource(SPOKE, flat(leaves))
    store.write_building(
        EDGE, Building(leaves, Sending(frozenset({("seg", text)}), leaves))
    )
    state = FolderStore(tmp_path, "lab").load()
    assert state.previous[SPOKE].leaves == leaves
    assert state.building[EDGE].reading == leaves
    assert state.building[EDGE].sending == Sending(frozenset({("seg", text)}), leaves)


def test_a_name_ending_in_sending_has_its_own_files(tmp_path: Path) -> None:
    odd, plain = ResourceKey("Profile", "x.sending"), ResourceKey("Profile", "x")
    store = FolderStore(tmp_path, "lab")
    sending = Sending(frozenset({("a",)}), {("a",): 1})
    store.write_resource(odd, flat({("a",): 1}))
    store.write_resource(plain, flat({("a",): 2}))
    store.write_building(odd, Building({("b",): 1}, sending))
    store.write_building(plain, Building({("b",): 2}))
    state = FolderStore(tmp_path, "lab").load()
    assert state.previous == {odd: flat({("a",): 1}), plain: flat({("a",): 2})}
    assert state.building == {
        odd: Building({("b",): 1}, sending),
        plain: Building({("b",): 2}),
    }


def record_fsyncs(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []
    monkeypatch.setattr(
        os,
        "fsync",
        lambda fd: calls.append(
            "fsync-dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "fsync"
        ),
    )
    return calls


def test_the_file_is_synced_before_it_replaces_the_old_one_then_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "lab").mkdir()
    calls = record_fsyncs(monkeypatch)
    real = os.replace
    monkeypatch.setattr(
        os, "replace", lambda a, b: (calls.append("replace"), real(a, b))
    )
    FolderStore(tmp_path, "lab").set_applied("abc")
    assert calls == ["fsync", "replace", "fsync-dir"]


def test_a_first_write_syncs_the_folders_it_creates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = os.open
    opened: list[Path] = []

    def recording_open(path: str | Path, flags: int, *args: int) -> int:
        if flags == os.O_RDONLY:
            opened.append(Path(path))
        return real(path, flags, *args)

    monkeypatch.setattr(os, "open", recording_open)
    FolderStore(tmp_path, "lab").set_applied("abc")
    assert {tmp_path, tmp_path / "lab"} <= set(opened)


def test_dropping_a_file_syncs_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.write_resource(SPOKE, flat({("a",): 1}))
    calls = record_fsyncs(monkeypatch)
    store.drop_resource(SPOKE)
    assert calls[-1:] == ["fsync-dir"]


def test_a_temporary_file_left_by_a_stop_is_swept_on_load(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.write_resource(SPOKE, flat({("a",): 1}))
    leftover = tmp_path / "lab/resources/profiles/.tmp-x"
    leftover.write_text("a")
    FolderStore(tmp_path, "lab").load()
    assert not leftover.exists()


def test_a_forget_stopped_before_the_ids_line_can_be_finished(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 7)
    store.write_resource(SPOKE, flat({("a",): 1}))
    store.write_building(SPOKE, Building({("b",): 2}))
    real = FolderStore.drop_id
    stops = [True]

    def stop(self: FolderStore, key: ResourceKey) -> None:
        if stops:
            stops.pop()
            raise RuntimeError("stopped")
        real(self, key)

    monkeypatch.setattr(FolderStore, "drop_id", stop)
    with pytest.raises(RuntimeError, match="stopped"):
        forget(store, SPOKE)
    assert files(tmp_path) == ["lab/ids.yaml"]
    assert SPOKE in FolderStore(tmp_path, "lab").load().ids
    forget(store, SPOKE)
    assert SPOKE not in FolderStore(tmp_path, "lab").load().ids


def test_completed_modules_are_one_sorted_line_each(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    hub = ResourceKey("Profile", "ut1 hub")
    store.set_completed(ModuleKey(SPOKE, "QOS"), ON)
    store.set_completed(ModuleKey(SPOKE, "deviceSettings"), ON)
    store.set_completed(ModuleKey(hub, "QOS"), Completion("7.0.1.2F", ON.on, None))
    assert (tmp_path / "lab/completed.yaml").read_text() == (
        "Profile ut1 hub QOS: 7.0.1.2F 2026-12-16\n"
        "Profile ut1-spoke QOS: 7.0.1.2 2026-12-16\n"
        "Profile ut1-spoke deviceSettings: 7.0.1.2 2026-12-16\n"
    )
    assert FolderStore(tmp_path, "lab").load().completed == {
        ModuleKey(SPOKE, "QOS"): ON,
        ModuleKey(SPOKE, "deviceSettings"): ON,
        ModuleKey(hub, "QOS"): Completion("7.0.1.2F", ON.on, None),
    }


def test_a_completion_names_its_fill_and_an_older_line_loads_without_one(
    tmp_path: Path,
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_completed(
        ModuleKey(SPOKE, "QOS"), ON._replace(fill_captured=date(2026, 12, 18))
    )
    text = (tmp_path / "lab/completed.yaml").read_text()
    assert text == "Profile ut1-spoke QOS: 7.0.1.2 2026-12-16 fill 2026-12-18\n"
    older = "Profile ut1-spoke deviceSettings: 7.0.1.2 2026-12-16\n"
    (tmp_path / "lab/completed.yaml").write_text(text + older)
    assert FolderStore(tmp_path, "lab").load().completed == {
        ModuleKey(SPOKE, "QOS"): Completion("7.0.1.2", ON.on, date(2026, 12, 18)),
        ModuleKey(SPOKE, "deviceSettings"): ON,
    }


def test_an_odd_release_round_trips(tmp_path: Path) -> None:
    odd = Completion("7.0: x #1", ON.on, None)
    FolderStore(tmp_path, "lab").set_completed(ModuleKey(SPOKE, "QOS"), odd)
    assert FolderStore(tmp_path, "lab").load().completed == {
        ModuleKey(SPOKE, "QOS"): odd
    }


def test_forget_drops_the_resources_completed_lines(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 7)
    store.set_completed(ModuleKey(SPOKE, "QOS"), ON)
    store.set_completed(ModuleKey(SPOKE, "deviceSettings"), ON)
    hub = ResourceKey("Profile", "ut1-hub")
    store.set_completed(ModuleKey(hub, "QOS"), ON)
    forget(store, SPOKE)
    assert FolderStore(tmp_path, "lab").load().completed == {ModuleKey(hub, "QOS"): ON}
    forget(store, hub)
    assert files(tmp_path) == []


def test_only_a_profiles_module_is_recorded_complete(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="only a profile's modules"):
        FolderStore(tmp_path, "lab").set_completed(ModuleKey(EDGE, "QOS"), ON)


SPOKE_X = ResourceKey("Profile", "ut1-spoke-x")
HUB = ResourceKey("Profile", "ut1-hub")


def recorded_spoke(tmp_path: Path) -> FolderStore:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 11871)
    store.write_resource(SPOKE, flat({("a",): 1}))
    store.set_completed(ModuleKey(SPOKE, "QOS"), ON)
    return store


def test_rename_moves_the_id_and_files(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 11871)
    store.write_resource(SPOKE, flat({("a",): 1}))
    old = (tmp_path / "lab/resources/profiles/ut1-spoke.yaml").read_text()
    before = store.changes
    store.rename(SPOKE, SPOKE_X)
    assert store.changes == before + 1
    assert (tmp_path / "lab/ids.yaml").read_text() == "Profile ut1-spoke-x: 11871\n"
    assert files(tmp_path) == [
        "lab/ids.yaml",
        "lab/resources/profiles/ut1-spoke-x.yaml",
    ]
    assert (tmp_path / "lab/resources/profiles/ut1-spoke-x.yaml").read_text() == old


def test_rename_of_a_building_resource_moves_building_and_sending(
    tmp_path: Path,
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 11871)
    building = Building({("b",): 2}, Sending(frozenset({("a",)}), {("a",): 1}))
    store.write_building(SPOKE, building)
    store.rename(SPOKE, SPOKE_X)
    assert files(tmp_path) == [
        "lab/building/profiles/ut1-spoke-x.yaml",
        "lab/ids.yaml",
        "lab/sending/profiles/ut1-spoke-x.yaml",
    ]
    assert FolderStore(tmp_path, "lab").load().building == {SPOKE_X: building}


def test_rename_moves_the_completed_lines(tmp_path: Path) -> None:
    store = recorded_spoke(tmp_path)
    store.set_completed(ModuleKey(SPOKE, "deviceSettings"), ON)
    store.set_completed(ModuleKey(HUB, "QOS"), ON)
    store.rename(SPOKE, SPOKE_X)
    assert FolderStore(tmp_path, "lab").load().completed == {
        ModuleKey(SPOKE_X, "QOS"): ON,
        ModuleKey(SPOKE_X, "deviceSettings"): ON,
        ModuleKey(HUB, "QOS"): ON,
    }


def test_rename_interrupted_before_the_ids_line_loads_the_old_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = recorded_spoke(tmp_path)
    real = os.replace

    def fail(source: str, target: Path) -> None:
        if Path(target).name == "ids.yaml":
            raise OSError("disk")
        real(source, target)

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk"):
        store.rename(SPOKE, SPOKE_X)
    assert "lab/resources/profiles/ut1-spoke-x.yaml" in files(tmp_path)
    monkeypatch.setattr(os, "replace", real)
    fresh = FolderStore(tmp_path, "lab")
    state = fresh.load()
    assert state.ids == {SPOKE: 11871}
    assert state.previous == {SPOKE: flat({("a",): 1})}
    assert state.completed == {ModuleKey(SPOKE, "QOS"): ON}
    assert files(tmp_path) == [
        "lab/completed.yaml",
        "lab/ids.yaml",
        "lab/resources/profiles/ut1-spoke.yaml",
    ]
    assert fresh.changes == 3


def test_rename_interrupted_after_the_ids_line_loads_the_new_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = recorded_spoke(tmp_path)
    real = Path.unlink

    def stop(self: Path, *, missing_ok: bool = False) -> None:
        if self.name == "ut1-spoke.yaml":
            raise RuntimeError("stopped")
        real(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", stop)
    with pytest.raises(RuntimeError, match="stopped"):
        store.rename(SPOKE, SPOKE_X)
    monkeypatch.setattr(Path, "unlink", real)
    state = FolderStore(tmp_path, "lab").load()
    assert state.ids == {SPOKE_X: 11871}
    assert state.previous == {SPOKE_X: flat({("a",): 1})}
    assert state.completed == {ModuleKey(SPOKE_X, "QOS"): ON}
    assert files(tmp_path) == [
        "lab/completed.yaml",
        "lab/ids.yaml",
        "lab/resources/profiles/ut1-spoke-x.yaml",
    ]


def test_rename_to_another_kind_is_refused(tmp_path: Path) -> None:
    store = recorded_spoke(tmp_path)
    with pytest.raises(ValueError, match="keeps the kind"):
        store.rename(SPOKE, ResourceKey("Edge", "ut1-spoke-x"))


def test_rename_onto_a_recorded_resource_is_refused(tmp_path: Path) -> None:
    store = recorded_spoke(tmp_path)
    store.set_id(SPOKE_X, 5)
    with pytest.raises(ValueError, match="ut1-spoke-x already has an ids line"):
        store.rename(SPOKE, SPOKE_X)


def test_rename_of_a_resource_with_no_ids_line_is_refused(tmp_path: Path) -> None:
    store = FolderStore(tmp_path, "lab")
    store.write_resource(SPOKE, flat({("a",): 1}))
    with pytest.raises(ValueError, match="ut1-spoke has no ids line"):
        store.rename(SPOKE, SPOKE_X)
    assert files(tmp_path) == ["lab/resources/profiles/ut1-spoke.yaml"]


def test_a_file_no_rename_left_is_kept_without_an_ids_line(tmp_path: Path) -> None:
    store = recorded_spoke(tmp_path)
    store.write_resource(SPOKE_X, flat({("a",): 2}))
    assert FolderStore(tmp_path, "lab").load().previous.keys() == {SPOKE, SPOKE_X}


def test_rename_interrupted_after_one_old_file_loads_the_new_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = FolderStore(tmp_path, "lab")
    store.set_id(SPOKE, 11871)
    building = Building({("b",): 2}, Sending(frozenset({("a",)}), {("a",): 1}))
    store.write_building(SPOKE, building)
    real = Path.unlink
    unlinked: list[Path] = []

    def stop(self: Path, *, missing_ok: bool = False) -> None:
        if self.name == "ut1-spoke.yaml" and unlinked:
            raise RuntimeError("stopped")
        unlinked.append(self)
        real(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", stop)
    with pytest.raises(RuntimeError, match="stopped"):
        store.rename(SPOKE, SPOKE_X)
    monkeypatch.setattr(Path, "unlink", real)
    state = FolderStore(tmp_path, "lab").load()
    assert (state.ids, state.building) == ({SPOKE_X: 11871}, {SPOKE_X: building})


def test_rename_interrupted_after_the_renaming_file_loads_the_old_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = recorded_spoke(tmp_path)
    real = os.replace

    def fail(source: str, target: Path) -> None:
        if Path(target).name == "ut1-spoke-x.yaml":
            raise OSError("disk")
        real(source, target)

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="disk"):
        store.rename(SPOKE, SPOKE_X)
    journal = (tmp_path / "lab/renaming.yaml").read_text()
    assert journal == "Profile ut1-spoke: Profile ut1-spoke-x\n"
    monkeypatch.setattr(os, "replace", real)
    state = FolderStore(tmp_path, "lab").load()
    assert (state.ids, state.completed) == (
        {SPOKE: 11871},
        {ModuleKey(SPOKE, "QOS"): ON},
    )
    assert "lab/renaming.yaml" not in files(tmp_path)


def test_rename_interrupted_before_the_renaming_file_goes_loads_the_new_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = recorded_spoke(tmp_path)
    real = Path.unlink

    def stop(self: Path, *, missing_ok: bool = False) -> None:
        if self.name == "renaming.yaml":
            raise RuntimeError("stopped")
        real(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", stop)
    with pytest.raises(RuntimeError, match="stopped"):
        store.rename(SPOKE, SPOKE_X)
    monkeypatch.setattr(Path, "unlink", real)
    fresh = FolderStore(tmp_path, "lab")
    state = fresh.load()
    assert (state.ids, state.completed) == (
        {SPOKE_X: 11871},
        {ModuleKey(SPOKE_X, "QOS"): ON},
    )
    assert files(tmp_path) == [
        "lab/completed.yaml",
        "lab/ids.yaml",
        "lab/resources/profiles/ut1-spoke-x.yaml",
    ]
    assert fresh.changes == 1


def test_a_malformed_renaming_file_is_named(tmp_path: Path) -> None:
    store = recorded_spoke(tmp_path)
    (tmp_path / "lab/renaming.yaml").write_text("Profile ut1-spoke: 5\n")
    with pytest.raises(StateError, match=r"renaming\.yaml:1"):
        store.load()
