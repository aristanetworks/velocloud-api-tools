import copy
from typing import Annotated, Any, Literal

import pytest
import ui_bases
from pydantic import MISSING, Discriminator
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData, WanData
from pyvelo.core import VcoModel
from pyvelo.core.fields import KeyField, Secret
from pyvelo.engine import pairing
from pyvelo.engine.annotations import ServerOwned
from pyvelo.engine.check import Checked, check, redo
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set, apply, diff
from pyvelo.engine.document import Context, target
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.paths import FieldStep, ItemStep
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.secrets import MASK
from segment_helpers import GLOBAL, qos_entry, qos_rule

from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    built_rule,
    qos,
    rules_of,
)
from .test_ds_rules import _ds, _seg  # pyright: ignore[reportPrivateUsage]

DS = schema_of(DeviceSettingsData)
PROFILE_DS = Scope("profile", "deviceSettings")
EDGE_DS = Scope("edge", "deviceSettings")
WAN = schema_of(WanData)
EDGE_WAN = Scope("edge", "WAN")


def _web() -> dict[str, Json]:
    return built_rule({"name": "Web", "match": {"appid": 5}})


def _at(value: Json, *steps: str | int) -> Json:
    for step in steps:
        if isinstance(step, str):
            assert is_dict(value)
        else:
            assert is_list(value)
        value = value[step]  # pyright: ignore[reportArgumentType,reportCallIssue]
    return value


def _added_web() -> tuple[tuple[Edit, ...], Json]:
    edits = diff(QOS, qos(), qos(_web()), PROFILE_QOS)
    return edits, apply(QOS, edits, qos(), PROFILE_QOS)


def test_an_edit_the_vco_stored_is_held() -> None:
    edits, sent = _added_web()
    found = check(QOS, edits, sent, copy_json(sent), PROFILE_QOS)
    assert found == Checked(held=edits, left_out=(), lost=(), server=())
    assert found.ok


def test_a_delete_beside_an_item_sharing_its_logical_id_is_held() -> None:
    shared = "00000000-0000-0000-0000-000000000001"
    probes: list[Json] = [
        {"name": "p1", "logicalId": shared},
        {"name": "p2", "logicalId": shared},
        {"name": "p3", "logicalId": "00000000-0000-0000-0000-000000000003"},
    ]
    stored: Json = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "g"},
                "routes": {"icmpProbes": probes},
            }
        ]
    }
    document: Json = {
        "segments": {"g": {"routes": {"icmpProbes": {"p1": {"_op": "delete"}}}}}
    }
    sent = target(DS, document, stored, ctx=Context(EDGE_DS))
    edits = diff(DS, stored, sent, EDGE_DS)
    assert [type(e) for e in edits] == [Remove]
    found = check(DS, edits, sent, copy_json(sent), EDGE_DS)
    assert found == Checked(held=edits, left_out=(), lost=(), server=())


def test_an_ipv6_address_stored_in_another_form_is_held() -> None:
    route = {
        "destination": "2001:db8:1::",
        "netmask": "",
        "cidrPrefix": "64",
        "gateway": "",
        "wanInterface": "GE3",
    }
    before = _ds(_seg(0, routes={"staticV6": []}))
    sent = _ds(_seg(0, routes={"staticV6": [route]}))
    edits = diff(DS, before, sent, EDGE_DS)
    assert edits
    stored = copy_json(sent)
    held = _at(stored, "segments", 0, "routes", "staticV6", 0)
    assert is_dict(held)
    held["destination"] = "2001:0db8:0001:0:0:0:0:0"
    found = check(DS, edits, sent, stored, EDGE_DS)
    assert found.lost == ()
    assert found.held == edits
    assert found.server == ()


def test_a_rule_id_the_vco_issued_is_never_a_loss() -> None:
    edits, sent = _added_web()
    stored = copy_json(sent)
    (rule,) = rules_of(stored)
    assert is_dict(rule)
    rule["ruleLogicalId"] = "5f0c0000-0000-4000-8000-000000000001"
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == ()
    assert found.ok
    assert found.server == ()


def test_a_field_the_vco_readds_is_left_out() -> None:
    held: Json = {"enabledForInterface": True, "loadSharing": "perFlow"}
    segment: dict[str, Json] = {"segment": {"segmentId": 0, "name": "Global Segment"}}
    before: Json = {"segments": [{**segment, "ecmp": held}]}
    sent: Json = {"segments": [segment]}
    edits = diff(DS, before, sent, PROFILE_DS, "exact")
    assert [type(edit) for edit in edits] == [Set]
    found = check(DS, edits, sent, before, PROFILE_DS)
    assert found.left_out == edits
    assert found.lost == ()
    assert found.server == ()


class _KindA(VcoModel):
    kind: Literal["a"] = "a"
    stamp: Annotated[str, ServerOwned()] = ""


class _KindB(VcoModel):
    kind: Literal["b"] = "b"


class _Kinded(VcoModel):
    item: Annotated[_KindA | _KindB, Discriminator("kind")] | MISSING = MISSING


def test_an_owned_edit_the_vco_stored_under_a_value_of_no_known_kind_is_held() -> None:
    root, scope = schema_of(_Kinded), Scope()
    before: Json = {"item": {"kind": "a", "stamp": "s0"}}
    sent: Json = {"item": {"kind": "a", "stamp": "s1"}}
    stored: Json = {"item": {"kind": "c", "stamp": "s1"}}
    edits = diff(root, before, sent, scope, "exact")
    assert [type(e) for e in edits] == [Set]
    assert check(root, edits, sent, stored, scope) == Checked(
        held=edits, left_out=(), lost=(), server=()
    )


def test_an_owned_edit_the_vco_stored_differently_under_no_known_kind_is_lost() -> None:
    root, scope = schema_of(_Kinded), Scope()
    before: Json = {"item": {"kind": "a", "stamp": "s0"}}
    sent: Json = {"item": {"kind": "a", "stamp": "s1"}}
    stored: Json = {"item": {"kind": "c", "stamp": "s9"}}
    edits = diff(root, before, sent, scope, "exact")
    assert check(root, edits, sent, stored, scope).lost == edits


def test_a_default_the_vco_readds_where_the_write_had_none_is_no_server_change() -> (
    None
):
    held: Json = {"enabledForInterface": True}
    segment: dict[str, Json] = {"segment": {"segmentId": 0, "name": "Global Segment"}}
    guest: dict[str, Json] = {"segment": {"segmentId": 1, "name": "Guest"}}
    before: Json = {"segments": [segment]}
    sent: Json = {"segments": [segment, guest]}
    edits = diff(DS, before, sent, PROFILE_DS)
    assert [type(edit) for edit in edits] == [Add]
    stored: Json = {"segments": [{**segment, "ecmp": held}, {**guest, "ecmp": held}]}
    found = check(DS, edits, sent, stored, PROFILE_DS)
    assert found.held == edits
    assert found.server == ()


def test_an_edit_the_vco_dropped_is_lost_and_its_redo_document_reads_back_to_it() -> (
    None
):
    edits, sent = _added_web()
    stored = qos()
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert not found.ok
    assert found.held == ()
    document = redo(QOS, found.lost, stored, PROFILE_QOS)
    read = target(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert diff(QOS, sent, read, PROFILE_QOS) == ()


def _routed_lag(*filters: dict[str, Json]) -> dict[str, Json]:
    row = ui_bases.ui_routed("LAG1")
    row["ospf"]["inboundRouteLearning"] = {
        "defaultAction": "LEARN",
        "filters": list(filters),
    }
    return row


def test_an_ospf_filter_is_held_when_the_vco_keeps_a_removed_interface() -> None:
    route: dict[str, Json] = {
        "cidrIp": "10.1.0.0",
        "cidrPrefix": "16",
        "exactMatch": True,
        "action": "IGNORE",
    }
    sfp = ui_bases.ui_routed("SFP1")
    before = _ds(layer="edge", routedInterfaces=[_routed_lag(), sfp])
    wanted = _ds(layer="edge", routedInterfaces=[_routed_lag(route)])
    edits = diff(DS, before, wanted, EDGE_DS)
    assert {type(edit) for edit in edits} == {Add, Remove}
    sent = apply(DS, edits, before, EDGE_DS)
    stored = _ds(layer="edge", routedInterfaces=[_routed_lag(route), sfp])
    found = check(DS, edits, sent, stored, EDGE_DS)
    assert found.held == tuple(edit for edit in edits if isinstance(edit, Add))
    removed = [edit for edit in edits if isinstance(edit, Remove)]
    assert [(type(e), e.path) for e in found.lost] == [
        (Remove, e.path) for e in removed
    ]


def test_another_writers_change_is_a_server_change() -> None:
    edits, sent = _added_web()
    stored = copy_json(sent)
    rules = _at(stored, "segments", 0, "rules")
    assert is_list(rules)
    rules.append(built_rule({"name": "Mail", "match": {"appid": 7}}))
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.ok
    assert found.held == edits
    assert len(found.server) == 1
    assert isinstance(found.server[0], Add)
    assert is_dict(found.server[0].item)
    assert found.server[0].item["name"] == "Mail"


def _outbound(*rules: dict[str, Json]) -> Json:
    segment: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
    return {"segments": [{"segment": segment, "outbound": list(rules)}]}


def _fw_rule(dscp: int, rule_id: str, scope: Scope, **extra: Json) -> dict[str, Json]:
    layer = "edge" if scope.layer == "edge" else "profile"
    rule = ui_bases.ui_rule("firewall", "outbound", "Web", layer=layer)
    rule["match"]["dscp"] = dscp
    return rule | {"loggingEnabled": False, "ruleLogicalId": rule_id, **extra}


@pytest.mark.parametrize("scope", [PROFILE_FW, EDGE_FW])
def test_a_firewall_edit_whose_rule_id_the_vco_reissued_is_held_with_no_server_change(
    scope: Scope,
) -> None:
    edits = diff(
        FIREWALL,
        _outbound(_fw_rule(1, "a", scope)),
        _outbound(_fw_rule(2, "a", scope)),
        scope,
    )
    sent = apply(FIREWALL, edits, _outbound(_fw_rule(1, "a", scope)), scope)
    found = check(FIREWALL, edits, sent, _outbound(_fw_rule(2, "b", scope)), scope)
    assert found == Checked(held=edits, left_out=(), lost=(), server=())


@pytest.mark.parametrize("scope", [PROFILE_QOS, EDGE_QOS])
def test_a_qos_edit_whose_rule_id_the_vco_reissued_is_held_with_no_server_change(
    scope: Scope,
) -> None:
    def rule(appid: int, rule_id: str) -> Json:
        return qos(
            built_rule(
                {"name": "Web", "match": {"appid": appid}, "ruleLogicalId": rule_id},
                scope,
            )
        )

    edits = diff(QOS, rule(5, "a"), rule(6, "a"), scope)
    sent = apply(QOS, edits, rule(5, "a"), scope)
    found = check(QOS, edits, sent, rule(6, "b"), scope)
    assert found == Checked(held=edits, left_out=(), lost=(), server=())


def test_a_rename_beside_a_new_rule_taking_its_old_name_is_told_apart_by_id() -> None:
    def rule(name: str, rule_id: str, dport: int | None = None) -> dict[str, Json]:
        match: dict[str, Json] = {} if dport is None else {"dport_low": dport}
        return built_rule(
            {"name": name, "match": match, "ruleLogicalId": rule_id}, EDGE_QOS
        )

    web, web_new = (
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000003",
    )
    other = "00000000-0000-4000-8000-000000000002"
    raw = qos(rule("web", web, 80), rule("other", other))
    wanted = qos(
        rule("web-old", web, 443), rule("web", web_new, 80), rule("other", other)
    )
    edits = diff(QOS, raw, wanted, EDGE_QOS)
    sent = apply(QOS, edits, raw, EDGE_QOS)
    dropped = next(
        e
        for e in edits
        if isinstance(e, Set) and e.path.steps[-1] == FieldStep("dport_low")
    )
    stored = apply(QOS, tuple(e for e in edits if e != dropped), raw, EDGE_QOS)
    found = check(QOS, edits, sent, stored, EDGE_QOS)
    assert found.lost == (dropped,)
    assert found.held == tuple(e for e in edits if e != dropped)


@pytest.mark.parametrize("scope", [PROFILE_FW, EDGE_FW])
def test_another_writers_change_to_a_reissued_rule_is_still_a_server_change(
    scope: Scope,
) -> None:
    edits = diff(
        FIREWALL,
        _outbound(_fw_rule(1, "a", scope)),
        _outbound(_fw_rule(2, "a", scope)),
        scope,
    )
    sent = apply(FIREWALL, edits, _outbound(_fw_rule(1, "a", scope)), scope)
    stored = _outbound(_fw_rule(2, "b", scope, loggingEnabled=True))
    found = check(FIREWALL, edits, sent, stored, scope)
    assert found.held == edits
    (change,) = found.server
    assert isinstance(change, Set)
    assert (change.before, change.after) == (False, True)
    assert change.path.steps[-1].wire == "loggingEnabled"  # pyright: ignore[reportAttributeAccessIssue]


class _Login(VcoModel):
    name: Annotated[str, KeyField("name")] = ""
    password: Annotated[str, Secret()] = ""


class _Logins(VcoModel):
    logins: list[_Login] = ModelField(default_factory=list[_Login])


def test_a_secret_place_is_masked_in_the_redo_document() -> None:
    root, scope = schema_of(_Logins), Scope()
    sent: Json = {"logins": [{"name": "ops", "password": "hunter2"}]}
    stored: Json = {"logins": []}
    edits = diff(root, stored, sent, scope)
    found = check(root, edits, sent, stored, scope)
    assert [e.path for e in found.lost] == [e.path for e in edits]
    assert "hunter2" not in repr(found.lost)
    document = redo(root, found.lost, stored, scope)
    assert "hunter2" not in repr(document)
    assert MASK in repr(document)
    assert not same_json(document, sent)


def _wan(*classes: Json) -> Json:
    link = ui_bases.ui_wan_link()
    link["classesOfService"]["classesOfService"] = list(classes)
    return {
        "links": [
            link | {"internalId": "00000000-0000-0000-0000-000000000043", "name": "w"}
        ]
    }


def _class(pct: int, tags: list[Json], item_id: str) -> dict[str, Json]:
    return {"bandwidthPct": pct, "dscpTags": tags, "id": item_id}


def _inserted_before_an_edited_class() -> tuple[tuple[Edit, ...], Json]:
    first: Json = {"bandwidthPct": 1, "dscpTags": []}
    old = "00000000-0000-0000-0000-00000000000f"
    new = "00000000-0000-0000-0000-00000000000e"
    before = _wan(first, _class(2, [], old))
    after = _wan(first, _class(5, [], new), _class(2, ["b"], old))
    edits = diff(WAN, before, after, EDGE_WAN)
    assert any(isinstance(edit, Add) and edit.item == "b" for edit in edits)
    return edits, apply(WAN, edits, before, EDGE_WAN)


def test_an_add_inside_a_positional_item_after_an_insert_is_held() -> None:
    edits, sent = _inserted_before_an_edited_class()
    found = check(WAN, edits, sent, copy_json(sent), EDGE_WAN)
    assert found.lost == ()
    assert found.ok


def test_an_add_inside_a_positional_item_the_vco_dropped_is_lost() -> None:
    edits, sent = _inserted_before_an_edited_class()
    stored = copy_json(sent)
    held = _at(stored, "links", 0, "classesOfService", "classesOfService", 2)
    assert is_dict(held)
    held["dscpTags"] = []
    assert not check(WAN, edits, sent, stored, EDGE_WAN).ok


def test_a_keyed_add_stored_beyond_its_intended_neighbor_is_lost() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    sent, stored = qos(a, b, c), qos(a, c, b)
    edits = diff(QOS, qos(a, c), sent, PROFILE_QOS)
    assert edits == (Add(RULES, b, ItemStep("A")),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert not found.ok
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    assert (
        diff(
            QOS, sent, target(QOS, retry, stored, ctx=Context(PROFILE_QOS)), PROFILE_QOS
        )
        == ()
    )


def test_an_unrelated_insertion_between_a_keyed_add_and_its_anchor_is_held() -> None:
    a, b, c, x = (built_rule({"name": name}) for name in ("A", "B", "C", "X"))
    sent, stored = qos(a, b, c), qos(a, x, b, c)
    edits = diff(QOS, qos(a, c), sent, PROFILE_QOS)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.held == edits
    assert found.server == (Add(RULES, x, ItemStep("A")),)
    assert found.ok


def test_a_missing_moved_item_is_lost_and_recreated_from_the_sent_item() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    sent, stored = qos(b, a, c), qos(a, c)
    edits = (Move(RULES.child(ItemStep("B")), None),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert not found.ok
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    assert (
        diff(
            QOS, sent, target(QOS, retry, stored, ctx=Context(PROFILE_QOS)), PROFILE_QOS
        )
        == ()
    )


def test_a_missing_moved_item_without_a_sent_item_has_no_redo() -> None:
    a = built_rule({"name": "A"})
    stored = qos(a)
    edits = (Move(RULES.child(ItemStep("B")), None),)
    found = check(QOS, edits, stored, stored, PROFILE_QOS)
    assert found.lost == edits
    assert redo(QOS, found.lost, stored, PROFILE_QOS) == {}


def test_redo_of_an_add_restores_both_the_value_and_its_placement() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    wrong_b = built_rule({"name": "B", "match": {"appid": 5}})
    sent, stored = qos(a, b, c), qos(a, c, wrong_b)
    edits = diff(QOS, qos(a, c), sent, PROFILE_QOS)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    restored = target(QOS, retry, stored, ctx=Context(PROFILE_QOS))
    assert diff(QOS, sent, restored, PROFILE_QOS) == ()


def test_a_move_is_held_with_an_unrelated_insertion_between_it_and_its_anchor() -> None:
    a, b, c, x = (built_rule({"name": name}) for name in ("A", "B", "C", "X"))
    sent, stored = qos(a, b, c), qos(a, x, b, c)
    edits = (Move(RULES.child(ItemStep("B")), ItemStep("A")),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.held == edits
    assert found.ok


def test_a_move_crossing_a_farther_intended_peer_is_lost() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    sent, stored = qos(b, a, c), qos(c, b, a)
    edits = diff(QOS, qos(a, b, c), sent, PROFILE_QOS)
    assert edits == (Move(RULES.child(ItemStep("B")), None),)

    found = check(QOS, edits, sent, stored, PROFILE_QOS)

    assert found.held == ()
    assert found.lost == edits
    assert not found.ok
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    restored = target(QOS, retry, stored, ctx=Context(PROFILE_QOS))
    assert restored == qos(b, c, a)
    assert check(QOS, edits, sent, restored, PROFILE_QOS).held == edits


def test_a_move_with_ambiguous_stored_identity_does_not_recreate_an_item() -> None:
    a, b = (built_rule({"name": name}) for name in ("A", "B"))
    sent, stored = qos(b, a), qos(a, b, b)
    edits = (Move(RULES.child(ItemStep("B")), None),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert redo(QOS, found.lost, stored, PROFILE_QOS) == {}


def test_a_keyed_add_is_lost_if_its_requested_anchor_is_missing() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    sent, stored = qos(a, b, c), qos(b, c)
    edits = (Add(RULES, b, ItemStep("A")),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert redo(QOS, found.lost, stored, PROFILE_QOS) == {}


def test_redo_rebuilds_an_edited_missing_move_and_keeps_unrelated_edits() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    edited_b = built_rule({"name": "B", "match": {"appid": 5}})
    edited_c = built_rule({"name": "C", "match": {"appid": 9}})
    before, sent, stored = qos(a, b, c), qos(edited_b, a, edited_c), qos(a, c)
    edits = diff(QOS, before, sent, PROFILE_QOS)
    assert edits[-1] == Move(RULES.child(ItemStep("B")), None)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    restored = target(QOS, retry, stored, ctx=Context(PROFILE_QOS))
    assert diff(QOS, sent, restored, PROFILE_QOS) == ()


def test_redo_can_restore_a_move_when_the_item_is_still_present() -> None:
    a, b, c = (built_rule({"name": name}) for name in ("A", "B", "C"))
    sent, stored = qos(b, a, c), qos(a, c, b)
    edits = (Move(RULES.child(ItemStep("B")), None),)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    retry = redo(QOS, found.lost, stored, PROFILE_QOS)
    restored = target(QOS, retry, stored, ctx=Context(PROFILE_QOS))
    assert diff(QOS, sent, restored, PROFILE_QOS) == ()


def _named_segment(name: str, *kinds: str) -> Json:
    levels: Json = {"high": {"value": 0}, "normal": {"value": 0}, "low": {"value": 0}}
    mapping: dict[str, Json] = {kind: copy_json(levels) for kind in kinds}
    segment: dict[str, Json] = {"segmentId": 0, "name": name}
    return {"segments": [{"segment": segment, "cosMapping": mapping}]}


def test_a_segment_rename_the_vco_stored_is_held() -> None:
    before = _named_segment("old", "transactional")
    after = _named_segment("new", "transactional")
    edits = diff(QOS, before, after, EDGE_QOS)
    sent = apply(QOS, edits, before, EDGE_QOS)
    found = check(QOS, edits, sent, sent, EDGE_QOS)
    assert found.ok
    assert len(found.held) == len(edits)


def test_a_segment_rename_is_held_when_the_vco_drops_an_edit_inside_it() -> None:
    before = _named_segment("old", "transactional")
    after = _named_segment("new")
    edits = diff(QOS, before, after, EDGE_QOS)
    sent = apply(QOS, edits, before, EDGE_QOS)
    rename = next(e for e in edits if isinstance(e, Set) and e.after == "new")
    stored = apply(QOS, (rename,), before, EDGE_QOS)
    found = check(QOS, edits, sent, stored, EDGE_QOS)
    assert [e.path for e in found.lost] == [e.path for e in edits if e is not rename]


def test_a_segment_renamed_in_a_firewall_document_is_held() -> None:
    def segments(name: str) -> Json:
        return {"segments": [{"segment": {"name": name, "segmentId": 0}}]}

    edits = diff(FIREWALL, segments("2"), segments("b"), PROFILE_FW)
    assert len(edits) == 1
    sent = apply(FIREWALL, edits, segments("2"), PROFILE_FW)
    assert check(FIREWALL, edits, sent, sent, PROFILE_FW).lost == ()


def _sub_location(extra: Json, properties: Json, name: str) -> Json:
    location: Json = {"gwProperties": properties, "internalId": "", "name": name}
    return {
        "lan": {"managementTraffic": extra},
        "zscaler": {"config": {"subLocations": [location]}},
    }


def test_a_dropped_edit_beside_a_renamed_sub_location_is_the_only_loss() -> None:
    raw = _sub_location({"__extra_0": 1}, {}, "a")
    edits = diff(DS, raw, _sub_location({}, {"": None}, "a1"), EDGE_DS)
    assert len(edits) == 3
    (dropped,) = [e for e in edits if e.path.steps[0] == FieldStep("lan")]
    sent = apply(DS, edits, raw, EDGE_DS)
    stored = apply(DS, tuple(e for e in edits if e is not dropped), raw, EDGE_DS)
    assert check(DS, edits, sent, stored, EDGE_DS).lost == (dropped,)


def test_an_edit_dropped_inside_a_renamed_sub_location_is_redone_at_its_new_name() -> (
    None
):
    raw = _sub_location({}, {}, "a")
    edits = diff(DS, raw, _sub_location({}, {"": None}, "a1"), EDGE_DS)
    rename = next(e for e in edits if isinstance(e, Set) and e.after == "a1")
    sent = apply(DS, edits, raw, EDGE_DS)
    stored = apply(DS, (rename,), raw, EDGE_DS)
    found = check(DS, edits, sent, stored, EDGE_DS)
    assert found.held == (rename,)
    assert same_json(apply(DS, found.lost, stored, EDGE_DS), sent)


def test_a_chain_of_sub_location_renames_the_vco_dropped_is_all_lost() -> None:
    def locations(*named: tuple[str, str, Json]) -> Json:
        return {
            "zscaler": {
                "config": {
                    "subLocations": [
                        {"gwProperties": p, "internalId": i, "name": n}
                        for n, i, p in named
                    ]
                }
            }
        }

    raw = locations(("a", "x", {}), ("a1", "y", {}))
    wanted = locations(("a1", "x", {"k": 1}), ("a2", "y", {}))
    edits = diff(DS, raw, wanted, EDGE_DS)
    sent = apply(DS, edits, raw, EDGE_DS)
    found = check(DS, edits, sent, raw, EDGE_DS)
    assert found.held == ()
    assert found.lost == edits


@pytest.mark.parametrize("dropped", [0, 1])
def test_a_rule_given_another_id_is_lost_whole_when_either_half_is_dropped(
    dropped: int,
) -> None:
    held = qos(built_rule({"name": "Web", "match": {"appid": 5}, "ruleLogicalId": "x"}))
    wanted = qos(
        built_rule({"name": "Web", "match": {"appid": 6}, "ruleLogicalId": "y"})
    )
    edits = diff(QOS, held, wanted, PROFILE_QOS)
    assert [type(edit) for edit in edits] == [Remove, Add]
    sent = apply(QOS, edits, held, PROFILE_QOS)
    stored = apply(QOS, edits[:dropped] + edits[dropped + 1 :], held, PROFILE_QOS)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.lost == edits
    assert found.held == ()


def test_one_dropped_add_in_a_list_with_no_item_identity_loses_the_list() -> None:
    inside: Json = {"type": "source", "insideCidrIp": "10.0.0.0"}
    outside: Json = {"type": "dest", "outsideCidrIp": "11.0.0.0"}
    held: Json = _ds(_seg(0, nat={"dualRules": []}))
    wanted: Json = _ds(_seg(0, nat={"dualRules": [inside, outside]}))
    edits = diff(DS, held, wanted, EDGE_DS)
    assert len(edits) == 2
    sent = apply(DS, edits, held, EDGE_DS)
    stored = apply(DS, edits[:1], held, EDGE_DS)
    assert check(DS, edits, sent, stored, EDGE_DS).lost == edits


def test_a_dropped_move_of_a_segment_loses_the_edits_beneath_it() -> None:
    rule_: Json = {"type": "source", "insideCidrIp": "10.0.0.0"}
    held: Json = _ds(_seg(0, nat={"dualRules": []}), _seg(1))
    wanted: Json = _ds(_seg(1), _seg(0, nat={"dualRules": [rule_]}))
    edits = diff(DS, held, wanted, PROFILE_DS)
    assert [type(edit) for edit in edits] == [Add, Move]
    sent = apply(DS, edits, held, PROFILE_DS)
    stored = apply(DS, edits[:1], held, PROFILE_DS)
    found = check(DS, edits, sent, stored, PROFILE_DS)
    assert found.lost == edits
    without_add = apply(DS, edits[1:], held, PROFILE_DS)
    found = check(DS, edits, sent, without_add, PROFILE_DS)
    assert (found.held, found.lost) == (edits[1:], edits[:1])


def test_a_rule_given_another_id_leaves_a_vco_change_to_another_rule_reported() -> None:
    mail = built_rule({"name": "Mail", "match": {"appid": 9}, "ruleLogicalId": "m"})
    web: dict[str, Json] = {"name": "Web", "match": {"appid": 5}, "ruleLogicalId": "x"}
    held = qos(built_rule(web), mail)
    wanted = qos(
        built_rule({"name": "Web", "match": {"appid": 6}, "ruleLogicalId": "y"}), mail
    )
    edits = diff(QOS, held, wanted, PROFILE_QOS)
    assert [type(edit) for edit in edits] == [Remove, Add]
    sent = apply(QOS, edits, held, PROFILE_QOS)
    stored = copy_json(sent)
    match = _at(stored, "segments", 0, "rules", 1, "match")
    assert is_dict(match)
    match["appid"] = 10
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert (found.held, found.lost) == (edits, ())
    assert [change.path.steps[-3:] for change in found.server] == [
        (ItemStep("Mail"), FieldStep("match"), FieldStep("appid"))
    ]


def test_a_dropped_add_of_a_rule_given_another_id_beside_its_namesake_is_lost() -> None:
    other = built_rule({"name": "Web", "match": {"appid": 7}, "ruleLogicalId": "w"})
    held = qos(
        built_rule({"name": "Web", "match": {"appid": 5}, "ruleLogicalId": "x"}), other
    )
    wanted = qos(
        built_rule({"name": "Web", "match": {"appid": 6}, "ruleLogicalId": "y"}), other
    )
    edits = diff(QOS, held, wanted, PROFILE_QOS)
    removes = tuple(edit for edit in edits if isinstance(edit, Remove))
    assert [type(edit) for edit in edits] == [Remove, Add]
    sent = apply(QOS, edits, held, PROFILE_QOS)
    stored = apply(QOS, removes, held, PROFILE_QOS)
    found = check(QOS, edits, sent, stored, PROFILE_QOS)
    assert found.held == ()
    assert found.lost == edits


def _key_reads(monkeypatch: pytest.MonkeyPatch, count: int) -> int:
    root, scope = schema_of(MODULE_ROOTS["QOS"]), Scope("profile", "QOS")
    segment = qos_entry(GLOBAL)
    segment["rules"] = [qos_rule(i) for i in range(count)]
    before: Json = {"segments": [segment]}
    sent: Any = copy.deepcopy(before)
    for rule in sent["segments"][0]["rules"]:
        rule["match"]["dscp"] = 7
    edits = diff(root, before, sent, scope)
    calls = [0]
    original = pairing.key_of

    def counted(*args: Any, **kwargs: Any) -> Any:
        calls[0] += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(pairing, "key_of", counted)
    check(root, edits, sent, sent, scope)
    monkeypatch.setattr(pairing, "key_of", original)
    return calls[0]


def test_checking_a_save_reads_keys_in_proportion_to_its_rules(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small, large = _key_reads(monkeypatch, 100), _key_reads(monkeypatch, 200)
    assert large <= 2.3 * small
