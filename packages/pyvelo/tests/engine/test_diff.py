from typing import Annotated, Any, cast

import pytest
from pydantic import MISSING
from pydantic import Field as PydanticField
from pyvelo.client.models.configuration import DeviceSettingsData, QosData, WanData
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.device_settings.root import LoopbackInterface
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceSfpDsl,
)
from pyvelo.core import VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import diff as diff_module
from pyvelo.engine.annotations import Default, OwnOrder, ServerOwned
from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Move,
    Remove,
    Replace,
    Set,
    apply,
    diff,
)
from pyvelo.engine.json import ABSENT, Json, copy_json, same_json
from pyvelo.engine.normalize import is_owned, normalize
from pyvelo.engine.paths import EntryStep, FieldStep, ItemStep, Path, render
from pyvelo.engine.places import Place, Scope
from pyvelo.engine.schema import schema_of
from timing import fastest

QOS = schema_of(QosData)
PROFILE = Scope(layer="profile", module="QOS")


def doc(*rules: dict[str, Json]) -> Json:
    return {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "rules": list(rules),
            }
        ]
    }


def test_no_change_is_no_edit() -> None:
    a = doc({"name": "Web", "ruleLogicalId": "a"})
    assert diff(QOS, a, a, PROFILE) == ()


def test_a_rename_under_the_same_alt_key_is_one_item() -> None:
    a = doc({"name": "Web", "ruleLogicalId": "a", "__extra": 1})
    b = doc({"name": "Web2", "ruleLogicalId": "a", "__extra": 1})
    edits = diff(QOS, a, b, PROFILE)
    assert [type(e) for e in edits] == [Set]
    assert (
        render(edits[0].path, QOS, "wire")
        == 'segments["Global Segment"].rules[Web].name'
    )
    assert apply(QOS, edits, a, PROFILE) == b


def test_repeated_keys_round_trip() -> None:
    a = doc({"name": "Web", "action": {"x": 1}}, {"name": "Web", "action": {"x": 2}})
    b = doc({"name": "Web", "action": {"x": 2}}, {"name": "Web", "action": {"x": 3}})
    assert same_json(apply(QOS, diff(QOS, a, b, PROFILE, "exact"), a, PROFILE), b)


def test_null_and_absent() -> None:
    description = schema_of(LoopbackInterface).field("description")
    assert description.nullable
    assert description.annotation(Default) is None
    logical = schema_of(SegmentMetadata).field("segment_logical_id")
    default = logical.annotation(Default)
    assert default is not None
    assert default.json is None

    ds, edge = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    lo: dict[str, Json] = {"cidrIp": "10.0.0.1"}
    a: Json = {"loopbackInterfaces": {"lo1": lo}}
    b: Json = {"loopbackInterfaces": {"lo1": {**lo, "description": None}}}
    at = Path((FieldStep("loopbackInterfaces"), EntryStep("lo1")))
    assert diff(ds, a, b, edge) == (
        Set(at.child(FieldStep("description")), ABSENT, None),
    )

    c = doc()
    d: Json = {
        "segments": [
            {
                "segment": {
                    "segmentId": 0,
                    "name": "Global Segment",
                    "segmentLogicalId": None,
                },
                "rules": [],
            }
        ]
    }
    assert diff(QOS, c, d, PROFILE) == ()
    exact = diff(QOS, c, d, PROFILE, "exact")
    assert [type(e) for e in exact] == [Set]
    assert (
        render(exact[0].path, QOS, "wire")
        == 'segments["Global Segment"].segment.segmentLogicalId'
    )
    assert same_json(apply(QOS, exact, c, PROFILE), d)


def _segment(**extra: Json) -> Json:
    return {
        "segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}, **extra}]
    }


def test_ecmp_is_readded_on_a_profile_only() -> None:
    root = schema_of(DeviceSettingsData)
    a = _segment(ecmp={"enabledForInterface": True, "loadSharing": "perFlow"})
    b = _segment()
    assert diff(root, a, b, Scope("profile", "deviceSettings")) == ()
    edits = diff(root, a, b, Scope("edge", "deviceSettings"))
    assert [type(e) for e in edits] == [Set]
    assert render(edits[0].path, root, "wire") == 'segments["Global Segment"].ecmp'
    assert isinstance(edits[0], Set)
    assert edits[0].after is ABSENT


def _dsl(settings: Json) -> Json:
    return {"name": "SFP1", "sfpType": "dsl", "dslSettings": settings}


def test_a_change_of_variant_is_a_replace() -> None:
    root = schema_of(RoutedInterfaceSfpDsl)
    adsl: Json = {
        "mode": "adsl2",
        "properties": {
            "pvc": "0",
            "vpi": "8",
            "vci": "35",
            "vlan": "",
            "vlanidtx": "",
            "vlanidrx": "",
            "vlanoptx": "",
            "vlanoprx": "",
        },
    }
    vdsl: Json = {"mode": "vdsl2", "properties": {"profile": "17a"}}
    a, b = _dsl(adsl), _dsl(vdsl)
    edits = diff(root, a, b, Scope())
    assert edits == (Replace(Path((FieldStep("dslSettings"),)), adsl, vdsl),)
    result = apply(root, edits, a, Scope())
    assert result == b
    assert same_json(result, b)


def test_a_default_that_picks_the_variant_is_kept() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    a = _segment(css={"config": {"authenticationAlgorithm": "MD5"}})
    b = _segment(css={"config": {"IKEPROP": {}}})
    edits = diff(root, a, b, scope)
    assert [type(e) for e in edits] == [Replace]
    path = render(edits[0].path, root, "wire")
    assert path == 'segments["Global Segment"].css.config'
    assert diff(root, apply(root, edits, a, scope), b, scope) == ()


class Owned(VcoModel):
    name: str = ""
    stamp: Annotated[str | MISSING, ServerOwned()] = MISSING


def test_a_server_owned_value_is_no_edit_unless_exact() -> None:
    root = schema_of(Owned)
    a: Json = {"name": "x", "stamp": "1"}
    b: Json = {"name": "x", "stamp": "2"}
    assert diff(root, a, b, Scope()) == ()
    assert [type(e) for e in diff(root, a, b, Scope(), "exact")] == [Set]


def test_an_edit_off_the_document_raises() -> None:
    with pytest.raises(EditError):
        apply(
            QOS,
            (
                Set(
                    Path((FieldStep("segments"), ItemStep("Nope"), FieldStep("name"))),
                    "a",
                    "b",
                ),
            ),
            doc(),
            PROFILE,
        )


def test_apply_never_changes_its_document() -> None:
    a = doc({"name": "Web"}, {"name": "Mail"})
    b = doc({"name": "Mail"}, {"name": "Ftp"})
    before = doc({"name": "Web"}, {"name": "Mail"})
    result = apply(QOS, diff(QOS, a, b, PROFILE), a, PROFILE)
    assert a == before
    assert same_json(result, b)


def test_two_items_that_swap_their_keys_round_trip() -> None:
    a = doc(
        {"name": "Web", "ruleLogicalId": "1"}, {"name": "Mail", "ruleLogicalId": "2"}
    )
    b = doc(
        {"name": "Mail", "ruleLogicalId": "1"}, {"name": "Web", "ruleLogicalId": "2"}
    )
    edits = diff(QOS, a, b, PROFILE)
    assert [type(e) for e in edits] == [Set, Set]
    assert same_json(apply(QOS, edits, a, PROFILE), b)


def test_a_removed_added_and_moved_item() -> None:
    a = doc({"name": "A"}, {"name": "B"}, {"name": "C"})
    b = doc({"name": "C"}, {"name": "A"}, {"name": "D"})
    edits = diff(QOS, a, b, PROFILE)
    rules = Path(
        (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("rules"))
    )
    assert edits == (
        Remove(rules.child(ItemStep("B")), {"name": "B"}),
        Move(rules.child(ItemStep("C")), None),
        Add(rules, {"name": "D"}, ItemStep("A")),
    )
    assert same_json(apply(QOS, edits, a, PROFILE), b)


def test_a_long_list_diffs_and_applies_quickly() -> None:
    rules: list[dict[str, Json]] = [
        {"name": f"rule-{n}", "ruleLogicalId": f"id-{n}", "action": {"x": n}}
        for n in range(300)
    ]
    changed = [dict(rule) for rule in rules]
    changed[10] = {**changed[10], "name": "renamed"}
    changed.insert(0, changed.pop(200))
    changed.append({"name": "new", "action": {"x": -1}})
    a, b = doc(*rules), doc(*changed)

    def diffed() -> tuple[tuple[Edit, ...], Json]:
        edits = diff(QOS, a, b, PROFILE)
        return edits, apply(QOS, edits, a, PROFILE)

    (edits, result), elapsed = fastest(diffed)
    assert [type(e) for e in edits] == [Set, Move, Add]
    assert same_json(result, b)
    assert elapsed < 0.5


def test_unmodelled_shapes_compare_as_values() -> None:
    a: Json = {"segments": {"not": "a list"}, "qoe": [1, 2]}
    b: Json = {"segments": [], "qoe": [1, 3]}
    edits = diff(QOS, a, b, PROFILE)
    assert [type(e) for e in edits] == [Set, Set]
    assert same_json(apply(QOS, edits, a, PROFILE), b)


class _Row(VcoModel):
    name: str
    size: int = 0


class _Rows(VcoModel):
    rows: Annotated[list[_Row], KeyField("name"), OwnOrder()] = PydanticField(
        default_factory=list
    )


def test_a_list_in_its_own_order_has_no_move_and_adds_last() -> None:
    root = schema_of(_Rows)
    a: Json = {"rows": [{"name": "a"}, {"name": "b"}]}
    b: Json = {"rows": [{"name": "c"}, {"name": "b"}, {"name": "a"}]}
    rows = Path((FieldStep("rows"),))
    edits = diff(root, a, b, Scope())
    assert edits == (Add(rows, {"name": "c"}, ItemStep("b")),)
    assert diff(root, apply(root, edits, a, Scope()), b, Scope()) == ()
    exact = diff(root, a, b, Scope(), "exact")
    assert {type(e) for e in exact} == {Add, Move}
    assert same_json(apply(root, exact, a, Scope()), b)


def test_equal_items_that_share_an_id_are_no_edit() -> None:
    wan = schema_of(WanData)
    cos: Json = [{"id": "A", "name": "z"}, {"name": "x"}, {"id": "A", "name": "z"}]
    a: Json = {
        "links": [{"logicalId": "L1", "classesOfService": {"classesOfService": cos}}]
    }
    assert diff(wan, a, a, Scope("edge", "WAN")) == ()


def test_items_told_apart_only_by_an_owned_id_equal_their_normal_form() -> None:
    a = doc({"ruleLogicalId": "1"}, {"ruleLogicalId": "2"})
    normal = normalize(QOS, a, PROFILE)
    assert normal == {
        "segments": [{"segment": {"name": "Global Segment"}, "rules": [{}, {}]}]
    }
    assert diff(QOS, a, normal, PROFILE) == ()


@pytest.mark.parametrize("ids", [("A", "B"), ("B", "A")])
def test_a_removed_item_that_cannot_be_identified_replaces_the_list(
    ids: tuple[str, str],
) -> None:
    items: list[dict[str, Json]] = [{"name": "Web", "ruleLogicalId": i} for i in ids]
    stored: list[Json] = [*items]
    a = doc(*items)
    b = doc({"name": "Web"})
    rules = Path(
        (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("rules"))
    )
    edits = diff(QOS, a, b, PROFILE)
    assert edits == (Replace(rules, stored, [{"name": "Web"}]),)
    assert same_json(apply(QOS, edits, a, PROFILE), b)


class _Counts(VcoModel):
    counts: dict[int, int] = PydanticField(default_factory=dict)


def test_an_int_keyed_map_adds_removes_and_changes_entries_by_number() -> None:
    root = schema_of(_Counts)
    a: Json = {"counts": {"1": 10, "2": 20, "07": 7}}
    b: Json = {"counts": {"2": 21, "3": 30}}
    edits = diff(root, a, b, Scope())
    assert edits == (
        Set(Path((FieldStep("counts"), EntryStep(2))), 20, 21),
        Set(Path((FieldStep("counts"), EntryStep(3))), ABSENT, 30),
        Set(Path((FieldStep("counts"), EntryStep(1))), 10, ABSENT),
        Set(Path((FieldStep("counts"), EntryStep("07"))), 7, ABSENT),
    )
    assert same_json(apply(root, edits, a, Scope()), b)


def test_an_object_left_out_equals_its_default_as_the_profile_holds_it() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("profile", "deviceSettings")
    relay: Json = {"enabled": False, "servers": [], "sourceFromSecondaryIp": False}
    dhcp: Json = {
        "dhcpRelay": relay,
        "enabled": True,
        "leaseTimeSeconds": 86400,
        "options": [],
    }
    network: dict[str, Json] = {"name": "New", "segmentId": 0}
    held: Json = {"lan": {"networks": [{**network, "dhcp": dhcp}]}}
    assert diff(root, held, {"lan": {"networks": [network]}}, scope) == ()


def _counted_children(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    seen: list[Path] = []

    def counting(place: Place, scope: Scope) -> bool:
        seen.append(place.path)
        return is_owned(place, scope)

    monkeypatch.setattr(diff_module, "is_owned", counting)
    return seen


def _many_rules() -> Json:
    rules: list[dict[str, Json]] = [
        {"name": f"r{n}", "ruleLogicalId": f"id{n}"} for n in range(200)
    ]
    return doc(*rules)


def test_an_equal_value_is_no_edit_without_visiting_a_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    a = _many_rules()
    b = copy_json(a)
    seen = _counted_children(monkeypatch)
    assert diff(QOS, a, b, PROFILE) == ()
    assert diff(QOS, a, a, PROFILE) == ()
    assert seen == []


def test_an_unequal_value_still_walks_to_its_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    a = _many_rules()
    b = copy_json(a)
    cast("Any", b)["segments"][0]["rules"][100]["name"] = "changed"
    seen = _counted_children(monkeypatch)
    assert [type(e) for e in diff(QOS, a, b, PROFILE)] == [Set]
    assert 0 < len(seen) < 20
