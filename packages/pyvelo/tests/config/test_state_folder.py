import os
from pathlib import Path

import pytest
from pyvelo.config.flatten import Flat
from pyvelo.config.model import ResourceKey
from pyvelo.config.state import EMPTY, Building, Sending
from pyvelo.config.state_folder import FolderStore, StateError

GROUP = ResourceKey("AddressGroup", "ut1-dc-servers")
SPOKE = ResourceKey("Profile", "ut1-spoke")
EDGE = ResourceKey("Edge", "ut1-edge")
ADDRESS = ("vlans", "corp", "address")


def flat(leaves: dict[tuple[str, ...], object]) -> Flat:
    return Flat(leaves, frozenset())  # pyright: ignore[reportArgumentType]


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
                ("segments", "Global Segment", "vpn"): {},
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
    assert state.previous[SPOKE].leaves[("segments", "Global Segment", "vpn")] == {}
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
        "lab/building/edges/ut1-edge.sending.yaml",
        "lab/building/edges/ut1-edge.yaml",
        "lab/ids.yaml",
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml",
        "lab/resources/profiles/ut1-spoke.yaml",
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
    assert again.changed
    other = FolderStore(tmp_path, "lab")
    other.write_resource(SPOKE, flat({("a",): 1}))
    other.set_pending(SPOKE)
    assert not other.changed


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
    ],
)
def test_a_malformed_file_is_named(tmp_path: Path, name: str, text: str) -> None:
    path = tmp_path / "lab" / name
    path.parent.mkdir(parents=True)
    path.write_text(text)
    with pytest.raises(StateError, match=name):
        FolderStore(tmp_path, "lab").load()


def test_missing_folder_loads_empty(tmp_path: Path) -> None:
    assert FolderStore(tmp_path, "lab").load() == EMPTY
