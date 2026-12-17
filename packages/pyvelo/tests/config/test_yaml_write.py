from collections.abc import Mapping
from pathlib import Path

import pytest
from pydantic import BaseModel
from pyvelo.config import yaml_edit, yaml_write
from pyvelo.config.flatten import FieldPath
from pyvelo.config.load import folder_of
from pyvelo.config.model import RESOURCES, Profile, Target
from pyvelo.config.yaml_write import WriteRefused, edited_text, write_yaml
from pyvelo.core.json import ABSENT, Json, Value

_CONFIG = Path(__file__).parent
_COMMITTED = sorted(
    p
    for folder in ("hub_and_spokes", "changes")
    for p in (_CONFIG / folder).rglob("*.yaml")
)
_MODELS: Mapping[str, type[BaseModel]] = {
    folder_of(kind).name: model for kind, model in RESOURCES.items()
}
_FW = ("segments", "Global Segment", "firewall")
_PROFILE = """\
# the spoke profile
kind: Profile
name: p
segments:
  Global Segment:
    firewall:
      # first: block x
      - name: x  # x line
        match: {destination: 10.0.1.0/24}
        action: deny
      # then: allow y
      - name: y
        match: {destination: 10.0.2.0/24}
        action: allow
vlans:
  # corporate
  corp:
    vlan_id: 10  # the corp id
    segment: Global Segment
    addressing: {mode: per_edge}
  # guests
  guest:
    vlan_id: 20
    segment: Global Segment
    addressing: {mode: per_edge}
# after vlans
"""


def _edited(edits: Mapping[FieldPath, Value]) -> str:
    return edited_text(_PROFILE, Profile, edits)


@pytest.mark.parametrize("file", _COMMITTED, ids=lambda p: str(p.relative_to(_CONFIG)))
def test_every_committed_file_round_trips_byte_for_byte(file: Path) -> None:
    text = file.read_text(encoding="utf-8")
    model = _MODELS.get(file.parent.name, Target)
    assert edited_text(text, model, {}) == text


def test_the_committed_files_are_found() -> None:
    assert len(_COMMITTED) >= 60


def test_setting_a_value_keeps_its_comment_and_the_flow_style_around_it() -> None:
    text = _edited(
        {
            ("vlans", "corp", "vlan_id"): 11,
            ("vlans", "guest", "addressing"): {
                "mode": "shared",
                "address": "10.0.0.1/24",
            },
        }
    )
    assert "    vlan_id: 11  # the corp id\n" in text
    assert "    addressing: {mode: shared, address: 10.0.0.1/24}\n" in text


def test_deleting_an_entry_keeps_the_comments_before_and_after_it() -> None:
    text = _edited({("vlans", "guest"): ABSENT})
    assert "  guest:" not in text
    assert text.endswith(
        "    addressing: {mode: per_edge}\n  # guests\n# after vlans\n"
    )


def test_deleting_the_first_entry_keeps_the_comments_before_the_next() -> None:
    text = _edited({("vlans", "corp"): ABSENT})
    assert "vlans:\n  # corporate\n  # guests\n  guest:\n" in text


def test_a_new_entry_goes_last_before_the_comments_that_follow_the_map() -> None:
    new: Json = {
        "vlan_id": 30,
        "segment": "Global Segment",
        "addressing": {"mode": "per_edge"},
    }
    text = _edited({("vlans", "voice"): new})
    assert text.endswith(
        "  voice:\n    vlan_id: 30\n    segment: Global Segment\n"
        "    addressing: {mode: per_edge}\n# after vlans\n"
    )


def test_missing_parents_are_created() -> None:
    text = _edited(
        {("segments", "Global Segment", "vpn", "conditional_backhaul"): True}
    )
    assert "    vpn:\n      conditional_backhaul: true\n" in text


def test_a_new_ordered_item_is_placed_by_the_order() -> None:
    item: Json = {
        "name": "z",
        "match": {"destination": "10.0.3.0/24"},
        "action": "allow",
    }
    text = _edited({(*_FW, "z"): item, _FW: ["x", "z", "y"]})
    assert text.index("name: x") < text.index("name: z") < text.index("name: y")
    assert text.index("# then: allow y") < text.index("name: y")


def test_reordering_carries_the_comments_before_each_item() -> None:
    text = _edited({_FW: ["y", "x"]})
    block = text[text.index("firewall:") : text.index("vlans:")]
    assert block == (
        "firewall:\n"
        "      # then: allow y\n"
        "      - name: y\n"
        "        match: {destination: 10.0.2.0/24}\n"
        "        action: allow\n"
        "      # first: block x\n"
        "      - name: x  # x line\n"
        "        match: {destination: 10.0.1.0/24}\n"
        "        action: deny\n"
    )


def test_set_members_are_added_in_sorted_place_and_removed() -> None:
    text = "kind: Target\nname: t\nvco: v\nenterprise: e\nretire:\n  edges: [a, c]\n"
    edges = ("retire", "edges")
    added = edited_text(text, Target, {(*edges, "b"): True, (*edges, "a"): ABSENT})
    assert added.endswith("  edges: [b, c]\n")


@pytest.mark.parametrize(
    ("edits", "refused", "reason"),
    [
        ({("vlans", "corp", "colour"): 1}, ("vlans", "corp", "colour"), "no field"),
        ({("vlans",): {}, ("vlans", "corp"): ABSENT}, ("vlans", "corp"), "also edited"),
        ({_FW: ["x"]}, _FW, "each item once"),
        ({(*_FW, "x"): "deny"}, (*_FW, "x"), "as a mapping"),
        (
            {("vlans", "corp", "vlan_id", "x"): 1},
            ("vlans", "corp", "vlan_id", "x"),
            "whole",
        ),
    ],
)
def test_edits_the_model_or_file_cannot_hold_are_refused(
    tmp_path: Path,
    edits: Mapping[FieldPath, Value],
    refused: FieldPath,
    reason: str,
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, edits)
    assert caught.value.file == file
    assert caught.value.paths == (refused,)
    assert reason in caught.value.reason
    assert file.read_text(encoding="utf-8") == _PROFILE
    assert [p.name for p in tmp_path.iterdir()] == ["p.yaml"]


def test_a_write_replaces_the_file_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    file.chmod(0o640)
    write_yaml(file, Profile, {("vlans", "guest", "vlan_id"): 21})
    assert file.read_text(encoding="utf-8") == _PROFILE.replace(
        "vlan_id: 20", "vlan_id: 21"
    )
    assert file.stat().st_mode & 0o777 == 0o640
    assert [p.name for p in tmp_path.iterdir()] == ["p.yaml"]


def test_edits_that_leave_an_invalid_document_are_refused(tmp_path: Path) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    path = ("vlans", "corp", "vlan_id")
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {path: ABSENT})
    assert caught.value.paths == (path,)
    assert "vlan_id" in caught.value.reason
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_a_written_file_that_reads_back_otherwise_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    monkeypatch.setattr(
        yaml_write,
        "edited_text",
        lambda text, *_: text.replace("vlan_id: 20", "vlan_id: 22"),
    )
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {("vlans", "guest", "vlan_id"): 21})
    assert caught.value.paths == (("vlans", "guest", "vlan_id"),)
    assert file.read_text(encoding="utf-8") == _PROFILE
    assert [p.name for p in tmp_path.iterdir()] == ["p.yaml"]


def test_an_edit_that_lands_on_another_node_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    apply_edits = yaml_edit.apply_edits

    def misplaced(
        root: dict[str, object],
        model: type[BaseModel],
        edits: Mapping[FieldPath, Value],
    ) -> None:
        moved = {("vlans", "guest", *p[2:]): v for p, v in edits.items()}
        apply_edits(root, model, moved)

    monkeypatch.setattr(yaml_write, "apply_edits", misplaced)
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {("vlans", "corp", "vlan_id"): 11})
    assert set(caught.value.paths) == {
        ("vlans", "corp", "vlan_id"),
        ("vlans", "guest", "vlan_id"),
    }
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_an_edit_that_drops_a_comment_outside_the_edited_nodes_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    edit = edited_text

    def dropping(
        text: str, model: type[BaseModel], edits: Mapping[FieldPath, Value]
    ) -> str:
        result = edit(text, model, edits)
        return result.replace("  # guests\n", "") if edits else result

    monkeypatch.setattr(yaml_write, "edited_text", dropping)
    with pytest.raises(WriteRefused, match="drop a comment line"):
        write_yaml(file, Profile, {("vlans", "corp", "vlan_id"): 11})
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_a_file_whose_comment_lines_ruamel_would_drop_is_refused(
    tmp_path: Path,
) -> None:
    text = (
        "kind: Profile\nname: p\nsegments:\n  Global Segment:\n    firewall:\n"
        "      - {name: x, match: {}, action: deny}\n"
        "      # then y\n"
        "      - {name: y, match: {}, action: allow}  # allow y\n"
    )
    file = tmp_path / "p.yaml"
    file.write_text(text, encoding="utf-8")
    with pytest.raises(WriteRefused, match="drop a comment line"):
        write_yaml(file, Profile, {("name",): "q"})
    assert file.read_text(encoding="utf-8") == text
