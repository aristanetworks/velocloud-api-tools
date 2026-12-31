from collections.abc import Mapping
from pathlib import Path

import pytest
from pydantic import BaseModel
from pyvelo.core.json import ABSENT, Json, Value
from pyvelo.manage import yaml_edit, yaml_write
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import folder_of
from pyvelo.manage.model import RESOURCES, Edge, Profile, Target
from pyvelo.manage.yaml_comments import Key, take_before
from pyvelo.manage.yaml_write import (
    Replacement,
    WriteRefused,
    checked_text,
    edited_text,
    read_written,
    replace_files,
)
from ruamel.yaml.comments import CommentedMap
from yaml_files import write_yaml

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
  10:
    name: corp  # the corp id
    segment: Global Segment
    advertise: true
    addressing: {mode: per_edge}
  # guests
  20:
    name: guest
    segment: Global Segment
    advertise: true
    addressing: {mode: per_edge}
# after vlans
"""


_NUMBERED = """\
kind: Profile
name: p
segments:
  # before 100
  100:  # the segment 100
    vpn: {conditional_backhaul: true}
    # its rules
    firewall:
      - name: x
        match: {}
        action: deny
  # after 100
# after segments
"""
_NUMBER = ("segments", "100")
_as_number_or_text = pytest.mark.parametrize(
    "text", [_NUMBERED, _NUMBERED.replace("100:", "'100':")], ids=["number", "text"]
)


def _edited(edits: Mapping[FieldPath, Value]) -> str:
    return edited_text(_PROFILE, Profile, edits)


def _checked(folder: Path, text: str, edits: Mapping[FieldPath, Value]) -> str:
    file = folder / "p.yaml"
    file.write_text(text, encoding="utf-8")
    return checked_text(read_written(file), Profile, edits)


@pytest.mark.parametrize("file", _COMMITTED, ids=lambda p: str(p.relative_to(_CONFIG)))
def test_every_committed_file_round_trips_byte_for_byte(file: Path) -> None:
    text = file.read_text(encoding="utf-8")
    model = _MODELS.get(file.parent.name, Target)
    assert edited_text(text, model, {}) == text


def test_a_list_opening_with_a_comment_keeps_each_item_on_its_own_lines() -> None:
    text = (
        "vlans:\n  lan:\n    dhcp:\n      options:\n          # first\n"
        "        - {code: 2, type: int32, value: 1}  # offset\n"
        "        - 7\n"
        "        - code: 4\n          type: addresses\n          value: [10.0.0.1]\n"
    )
    assert edited_text(text, Profile, {}) == text


def test_the_committed_files_are_found() -> None:
    assert len(_COMMITTED) >= 60


def test_setting_a_value_keeps_its_comment_and_the_flow_style_around_it() -> None:
    text = _edited(
        {
            ("vlans", "10", "name"): "main",
            ("vlans", "20", "addressing"): {
                "mode": "shared",
                "address": "10.0.0.1/24",
            },
        }
    )
    assert "    name: main  # the corp id\n" in text
    assert "    addressing: {mode: shared, address: 10.0.0.1/24}\n" in text


def test_deleting_an_entry_keeps_the_comments_before_and_after_it() -> None:
    text = _edited({("vlans", "20"): ABSENT})
    assert "  20:" not in text
    assert text.endswith(
        "    addressing: {mode: per_edge}\n  # guests\n# after vlans\n"
    )


def test_deleting_the_first_entry_keeps_the_comments_before_the_next() -> None:
    text = _edited({("vlans", "10"): ABSENT})
    assert "vlans:\n  # corporate\n  # guests\n  20:\n" in text


def test_a_new_entry_goes_last_before_the_comments_that_follow_the_map() -> None:
    new: Json = {
        "name": "voice",
        "segment": "Global Segment",
        "addressing": {"mode": "per_edge"},
        "advertise": True,
    }
    text = _edited({("vlans", "30"): new})
    assert text.endswith(
        "  30:\n    name: voice\n    segment: Global Segment\n"
        "    addressing: {mode: per_edge}\n    advertise: true\n# after vlans\n"
    )


@_as_number_or_text
def test_a_field_under_a_number_key_is_set_and_the_key_stays_as_written(
    tmp_path: Path, text: str
) -> None:
    edited = _checked(
        tmp_path, text, {(*_NUMBER, "vpn", "conditional_backhaul"): False}
    )
    assert edited == text.replace("true", "false")


@_as_number_or_text
def test_an_entry_with_a_number_key_is_replaced_and_the_key_stays_as_written(
    tmp_path: Path, text: str
) -> None:
    edited = _checked(tmp_path, text, {_NUMBER: {"vpn": {}}})
    key = text.splitlines()[4]
    assert edited == (
        "kind: Profile\nname: p\nsegments:\n  # before 100\n"
        f"{key}\n    vpn: {{}}\n  # after 100\n# after segments\n"
    )


@_as_number_or_text
def test_an_entry_with_a_number_key_is_removed(tmp_path: Path, text: str) -> None:
    text = text.replace("# after segments\n", "  other: {}\n# after segments\n")
    assert _checked(tmp_path, text, {_NUMBER: ABSENT}) == (
        "kind: Profile\nname: p\nsegments:\n  # before 100\n  # after 100\n"
        "  other: {}\n# after segments\n"
    )


@_as_number_or_text
def test_items_of_a_list_under_a_number_key_are_added_and_ordered(
    tmp_path: Path, text: str
) -> None:
    rules = (*_NUMBER, "firewall")
    rule: Json = {"name": "y", "match": {}, "action": "allow"}
    edited = _checked(tmp_path, text, {(*rules, "y"): rule, rules: ["y", "x"]})
    assert edited.index("# its rules") < edited.index("name: y")
    assert edited.index("name: y") < edited.index("name: x")
    assert edited.index("name: x") < edited.index("# after 100")


@_as_number_or_text
def test_a_new_entry_named_by_digits_is_written_last_and_in_quotes(
    tmp_path: Path, text: str
) -> None:
    after = "  # after 100\n# after segments\n"
    edited = _checked(tmp_path, text, {("segments", "200"): {"vpn": {}}})
    assert edited == text.replace(after, f"  '200':\n    vpn: {{}}\n{after}")


@_as_number_or_text
def test_a_new_parent_named_by_digits_is_written_in_quotes(
    tmp_path: Path, text: str
) -> None:
    edited = _checked(tmp_path, text, {("segments", "200", "vpn"): {}})
    new = ["  '200':", "    vpn: {}"]
    lines = edited.splitlines()
    assert [line for line in lines if line in new] == new
    assert [line for line in lines if line not in new] == text.splitlines()


@pytest.mark.parametrize("keys", [("1_000", "1000"), ("0b11", "3")])
def test_two_keys_that_ruamel_reads_as_one_number_are_refused(
    tmp_path: Path, keys: tuple[str, str]
) -> None:
    entries = "".join(f"  {key}: {{}}\n" for key in keys)
    text = f"kind: Profile\nname: p\nsegments:\n{entries}"
    with pytest.raises(WriteRefused) as caught:
        _checked(tmp_path, text, {("version",): 1})
    assert caught.value.reason == (
        "ruamel.yaml cannot read the file at line 5; if a key there looks like a"
        " number, such as 1_000, put it in quotes"
    )


def test_a_key_that_is_the_text_itself_comes_before_one_ruamel_reads_as_it(
    tmp_path: Path,
) -> None:
    text = "kind: Profile\nname: p\nsegments:\n  1_000: {}\n  '1000': {}\n"
    edited = _checked(tmp_path, text, {("segments", "1000"): {"vpn": {}}})
    assert edited == text.replace("'1000': {}", "'1000':\n    vpn: {}")


@_as_number_or_text
def test_a_field_is_added_to_a_file_that_ends_in_a_number_key(
    tmp_path: Path, text: str
) -> None:
    edited = _checked(tmp_path, text, {("version",): 1, ("renamed_from",): "q"})
    assert edited == text.replace("name: p\n", "name: p\nrenamed_from: q\n").replace(
        "  # after 100\n", "version: 1\n  # after 100\n"
    )


def test_missing_parents_are_created() -> None:
    text = _edited(
        {("segments", "Global Segment", "vpn", "conditional_backhaul"): True}
    )
    assert "    vpn:\n      conditional_backhaul: true\n" in text


@pytest.mark.parametrize(
    "path",
    [("vlans", "30", "name"), ("segments", "Other", "firewall", "x")],
)
def test_deleting_under_a_missing_parent_changes_nothing(
    tmp_path: Path, path: FieldPath
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    assert checked_text(read_written(file), Profile, {path: ABSENT}) == _PROFILE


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


def test_a_vlan_added_to_an_edge_trunk_is_a_number_in_its_place() -> None:
    text = (
        "kind: Edge\noverrides:\n  interfaces:\n"
        "    GE2: {mode: trunk, vlans: [2, 10]}\n"
    )
    vlans = ("overrides", "interfaces", "GE2", "vlans")
    added = edited_text(text, Edge, {(*vlans, "3"): True, (*vlans, "2"): ABSENT})
    assert added == text.replace("[2, 10]", "[3, 10]")


def test_set_members_are_added_in_sorted_place_and_removed() -> None:
    text = "kind: Target\nname: t\nvco: v\nenterprise: e\nretire:\n  edges: [a, c]\n"
    edges = ("retire", "edges")
    added = edited_text(text, Target, {(*edges, "b"): True, (*edges, "a"): ABSENT})
    assert added.endswith("  edges: [b, c]\n")


@pytest.mark.parametrize(
    ("edits", "refused", "reason"),
    [
        ({("vlans", "10", "colour"): 1}, ("vlans", "10", "colour"), "no field"),
        ({("vlans",): {}, ("vlans", "10"): ABSENT}, ("vlans", "10"), "also edited"),
        ({_FW: ["x"]}, _FW, "each item once"),
        ({(*_FW, "x"): "deny"}, (*_FW, "x"), "as a mapping"),
        (
            {("vlans", "10", "name", "x"): 1},
            ("vlans", "10", "name", "x"),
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
    write_yaml(file, Profile, {("vlans", "20", "name"): "lobby"})
    assert file.read_text(encoding="utf-8") == _PROFILE.replace(
        "name: guest", "name: lobby"
    )
    assert file.stat().st_mode & 0o777 == 0o640
    assert [p.name for p in tmp_path.iterdir()] == ["p.yaml"]


def test_a_failure_before_any_file_is_replaced_leaves_every_file_as_it_was(
    tmp_path: Path,
) -> None:
    first, missing = tmp_path / "a.yaml", tmp_path / "b.yaml"
    first.write_text(_PROFILE, encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        replace_files(
            [
                Replacement(first, "kind: Profile\n", first),
                Replacement(missing, "kind: Profile\n", tmp_path / "c.yaml"),
            ]
        )
    assert first.read_text(encoding="utf-8") == _PROFILE
    assert [p.name for p in tmp_path.iterdir()] == ["a.yaml"]


def test_edits_that_leave_an_invalid_document_are_refused(tmp_path: Path) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    path = ("vlans", "10", "name")
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {path: ABSENT})
    assert caught.value.paths == (path,)
    assert "vlans.10.name" in caught.value.reason
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_an_edit_that_writes_an_empty_value_is_refused(tmp_path: Path) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    rule: Json = {"name": "x", "match": {"destination": None}, "action": "deny"}
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {(*_FW, "x"): rule})
    assert caught.value.paths == (
        ("segments", "Global Segment", "firewall", "0", "match", "destination"),
    )
    assert caught.value.reason == (
        "the written file does not load: the key is empty;"
        " give a value or leave the key out"
    )
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_a_written_file_that_reads_back_otherwise_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")

    def elsewhere(root: dict[Key, object], *_: object) -> None:
        vlans = root["vlans"]
        assert isinstance(vlans, CommentedMap)
        vlans[20]["name"] = "elsewhere"

    monkeypatch.setattr(yaml_write, "apply_edits", elsewhere)
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {("vlans", "20", "name"): "lobby"})
    assert caught.value.paths == (("vlans", "20", "name"),)
    assert file.read_text(encoding="utf-8") == _PROFILE
    assert [p.name for p in tmp_path.iterdir()] == ["p.yaml"]


def test_an_edit_that_lands_on_another_node_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    apply_edits = yaml_edit.apply_edits

    def misplaced(
        root: dict[Key, object],
        model: type[BaseModel],
        edits: Mapping[FieldPath, Value],
    ) -> None:
        moved = {("vlans", "20", *p[2:]): v for p, v in edits.items()}
        apply_edits(root, model, moved)

    monkeypatch.setattr(yaml_write, "apply_edits", misplaced)
    with pytest.raises(WriteRefused) as caught:
        write_yaml(file, Profile, {("vlans", "10", "name"): "office"})
    assert set(caught.value.paths) == {
        ("vlans", "10", "name"),
        ("vlans", "20", "name"),
    }
    assert file.read_text(encoding="utf-8") == _PROFILE


def test_an_edit_that_drops_a_comment_outside_the_edited_nodes_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = tmp_path / "p.yaml"
    file.write_text(_PROFILE, encoding="utf-8")
    apply_edits = yaml_edit.apply_edits

    def dropping(
        root: dict[Key, object],
        model: type[BaseModel],
        edits: Mapping[FieldPath, Value],
    ) -> None:
        apply_edits(root, model, edits)
        vlans = root["vlans"]
        assert isinstance(vlans, CommentedMap)
        _ = take_before(vlans, 20)

    monkeypatch.setattr(yaml_write, "apply_edits", dropping)
    with pytest.raises(WriteRefused, match="drop a comment line"):
        write_yaml(file, Profile, {("vlans", "10", "name"): "office"})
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
