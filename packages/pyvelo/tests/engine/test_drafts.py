import time
import uuid
from typing import Any, Final, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData, QosData
from pyvelo.client.models.configuration.device_settings.root import LoopbackInterface
from pyvelo.client.models.configuration.firewall import FirewallOutboundRule
from pyvelo.client.models.configuration.firewall.rule_match import OutboundRuleMatch
from pyvelo.client.models.configuration.qos import QosSegment
from pyvelo.client.models.configuration.qos.common import RouteType
from pyvelo.client.models.configuration.qos.root import ServiceRateLimit
from pyvelo.client.models.enterprise import DomainAddressEntry
from pyvelo.client.schemas.enterprise import AddressObjectGroup
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine import draft as draft_module
from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
)
from pyvelo.engine.document import plan_edits, read_document
from pyvelo.engine.draft import Draft, DraftClosed, UnitKey, edit, edit_one
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import List, Object, schema_of
from pyvelo.engine.templates import template_for
from pyvelo.engine.views import items, segment_entry, value_of

from .document_support import qos, rules_of, save_refusals
from .test_backhaul import at
from .test_draft_layers import c6_holds
from .test_target_lists import rule as target_rule

GLOBAL: Json = {"segmentId": 0, "name": "Global Segment"}
GUEST: Json = {"segmentId": 1, "name": "Guest"}
SEGMENT = Path((FieldStep("segments"), ItemStep("Global Segment")))
OUTBOUND = SEGMENT.child(FieldStep("outbound"))
FIREWALL = UnitKey("firewall", "profile")
PROFILE_FW = Scope("profile", "firewall")
QOS_PROFILE = UnitKey("QOS", "profile")
AUTO_HUBS = "backhaulEdgesAutoSelection"


def fw_rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": {"allow_or_deny": "allow"}, **extra}


def rule(name: str) -> FirewallOutboundRule:
    return FirewallOutboundRule.model_validate(fw_rule(name))


def firewall(*rules: dict[str, Json], **top: Json) -> Json:
    return {
        **top,
        "segments": [
            {"segment": GLOBAL, "outbound": list(rules)},
            {"segment": GUEST, "outbound": []},
        ],
    }


def names(edits: tuple[Edit, ...]) -> list[str]:
    return [type(e).__name__ for e in edits]


def profile_edit(raw: Json) -> Any:
    return edit_one(FirewallData[Profile], raw, layer="profile")


def test_a_field_set_in_a_draft_is_one_set_edit() -> None:
    raw = firewall(fw_rule("Web"))
    kept = copy_json(raw)
    with profile_edit(raw) as (fw, d):
        fw.syslog_forwarding = True
    assert d.edits() == {
        FIREWALL: (Set(Path((FieldStep("syslog_forwarding"),)), ABSENT, after=True),)
    }
    assert raw == kept


def test_a_value_of_the_wrong_type_raises_at_the_line_and_changes_nothing() -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        web = segment_entry(fw, "Global Segment").outbound[0]
        with pytest.raises(DocumentError) as raised:
            web.logging_enabled = "loud"
        assert raised.value.rule == "invalid"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web")).child(
            FieldStep("loggingEnabled")
        )
        assert raised.value.data["errors"]
        with pytest.raises(DocumentError) as appended:
            segment_entry(fw, "Global Segment").outbound.append(
                cast("Any", {"name": 3})
            )
        assert appended.value.rule == "invalid"
        assert appended.value.path == OUTBOUND
        assert web.logging_enabled is False
        assert len(segment_entry(fw, "Global Segment").outbound) == 1
    assert d.edits() == {}


def test_an_unknown_field_raises_attribute_error() -> None:
    with profile_edit(firewall()) as (fw, d):
        with pytest.raises(AttributeError):
            fw.no_such_field = 1
        with pytest.raises(AttributeError):
            del fw.no_such_field
    assert d.edits() == {}


def test_a_server_owned_field_is_refused() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        web = segment_entry(fw, "Global Segment").outbound[0]
        with pytest.raises(DocumentError) as raised:
            web.rule_logical_id = str(uuid.uuid4())
        assert raised.value.rule == "server_owned"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web")).child(
            FieldStep("ruleLogicalId")
        )
    assert d.edits() == {}


def test_a_field_the_layer_does_not_write_is_refused() -> None:
    raw: Json = {"segments": [{"segment": GLOBAL, "rules": [], "defaults": []}]}
    with edit_one(QosData[Edge], raw, layer="edge") as (qos, d):
        segment = cast("Any", qos.segments[0])
        with pytest.raises(DocumentError) as raised:
            segment.defaults = []
        assert raised.value.rule == "layer"
        assert raised.value.path == SEGMENT.child(FieldStep("defaults"))
        with pytest.raises(DocumentError) as below:
            segment.defaults.append({})
        assert below.value.rule == "layer"
        assert below.value.path == SEGMENT.child(FieldStep("defaults"))
    assert d.edits() == {}


def test_append_insert_and_add_before_give_add_edits_in_place() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules.append(rule("Last"))
        rules.insert(0, rule("First"))
        added = items(rules).add(rule("Before Mail"), before="Mail")
        assert added.name == "Before Mail"
        assert [r.name for r in rules] == [
            "First",
            "Web",
            "Before Mail",
            "Mail",
            "Last",
        ]
    edits = d.edits()[FIREWALL]
    assert names(edits) == ["Add", "Add", "Add"]
    assert [
        cast("dict[str, Json]", e.item)["name"] for e in edits if isinstance(e, Add)
    ] == ["First", "Before Mail", "Last"]


def test_a_rename_onto_a_name_another_item_holds_is_refused() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        with pytest.raises(DocumentError) as raised:
            items(rules)["Web"].name = "Mail"
        assert raised.value.rule == "exists"
        assert raised.value.path == OUTBOUND.child(ItemStep("Mail"))
        assert [r.name for r in rules] == ["Web", "Mail"]
    assert d.edits() == {}


def test_a_rename_onto_the_name_of_an_added_rule_is_refused_and_reads_back() -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        _ = items(rules).add(rule(""), before="Web")
        with pytest.raises(DocumentError) as raised:
            items(rules)["Web"].name = ""
        assert raised.value.rule == "exists"
        assert raised.value.path == OUTBOUND.child(ItemStep(""))
    assert names(d.edits()[FIREWALL]) == ["Add"]
    drafted_reads_back(d, raw)


def test_a_segment_id_another_segment_holds_is_refused() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        with pytest.raises(DocumentError) as raised:
            segment_entry(fw, "Guest").segment.segment_id = 0
        assert raised.value.rule == "exists"
        assert raised.value.path == Path((FieldStep("segments"), ItemStep(0)))
        assert segment_entry(fw, "Guest").segment.segment_id == 1
    assert d.edits() == {}


def test_a_set_after_an_insert_ahead_reads_over_its_own_stored_item() -> None:
    sports: Json = {"hostname": "c", "sport_low": 10, "sport_high": 20}
    raw = firewall(
        fw_rule("Web", match={"hostname": "a"}),
        fw_rule("Web"),
        fw_rule("Web", match=sports),
    )
    https = {"dport_low": 443, "dport_high": 443}
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules.insert(0, rule("New"))
        rules[2].match = OutboundRuleMatch.model_validate(https)
        held = value_of(rules[2].match).model_dump(by_alias=True, exclude_unset=True)
        assert held == https
    c6_holds(d, FIREWALL, schema_of(FirewallData[Profile]), raw, None)


def test_a_field_deleted_after_a_rename_kept_by_a_lasting_id_reads_as_stored() -> None:
    raw = firewall(fw_rule("Web", ruleLogicalId="w1", loggingEnabled=True))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        items(rules)["Web"].name = "Web2"
        del items(rules)["Web2"].logging_enabled
    logging = OUTBOUND.child(ItemStep("Web2")).child(FieldStep("loggingEnabled"))
    assert Set(logging, before=True, after=False) in d.edits()[FIREWALL]
    c6_holds(d, FIREWALL, schema_of(FirewallData[Profile]), raw, None)


def test_adding_an_item_whose_key_exists_is_refused() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        with pytest.raises(DocumentError) as raised:
            rules.append(rule("Web"))
        assert raised.value.rule == "exists"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
        with pytest.raises(DocumentError) as anchored:
            _ = items(rules).add(rule("New"), before="Nothing")
        assert anchored.value.rule == "no_item"
        assert anchored.value.path == OUTBOUND.child(ItemStep("Nothing"))
        assert len(rules) == 1
    assert d.edits() == {}


def test_delete_and_move_by_name() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"), fw_rule("Dns"))
    with profile_edit(raw) as (fw, d):
        rules = items(segment_entry(fw, "Global Segment").outbound)
        del rules["Web"]
        rules.move("Dns", first=True)
        assert [r.name for r in rules] == ["Dns", "Mail"]
        with pytest.raises(DocumentError) as raised:
            del rules["Web"]
        assert raised.value.rule == "no_item"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
    edits = d.edits()[FIREWALL]
    assert sorted(names(edits)) == ["Move", "Remove"]
    removed = next(e for e in edits if isinstance(e, Remove))
    assert removed.path == OUTBOUND.child(ItemStep("Web"))
    moved = next(e for e in edits if isinstance(e, Move))
    assert moved.path == OUTBOUND.child(ItemStep("Dns"))


def test_a_repeated_name_refuses_a_move_by_name() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        rules = items(segment_entry(fw, "Global Segment").outbound)
        with pytest.raises(DocumentError) as raised:
            rules.move("Web", first=True)
        assert raised.value.rule == "several_items"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
    assert d.edits() == {}


def test_a_positional_replace_and_delete() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"), fw_rule("Dns"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules[0] = rule("Www")
        del rules[2]
        assert [r.name for r in rules] == ["Www", "Mail"]
        with pytest.raises(DocumentError) as raised:
            del rules[5]
        assert raised.value.rule == "no_item"
        assert raised.value.path == OUTBOUND.child(AtStep(5))
        with pytest.raises(DocumentError) as clash:
            rules[0] = rule("Mail")
        assert clash.value.rule == "exists"
    edits = d.edits()[FIREWALL]
    assert {e.path for e in edits if isinstance(e, Remove)} == {
        OUTBOUND.child(ItemStep("Web")),
        OUTBOUND.child(ItemStep("Dns")),
    }
    assert [
        cast("dict[str, Json]", e.item)["name"] for e in edits if isinstance(e, Add)
    ] == ["Www"]


def test_list_plus_equals_adds_the_items_once() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        segment = segment_entry(fw, "Global Segment")
        segment.outbound += [rule("Mail"), rule("Dns")]
        assert [r.name for r in segment.outbound] == ["Web", "Mail", "Dns"]
    assert names(d.edits()[FIREWALL]) == ["Add", "Add"]


def test_a_map_entry_set_and_deleted() -> None:
    raw: Json = {
        "segments": [{"segment": GLOBAL}],
        "loopbackInterfaces": {"lo0": {"cidrIp": "10.0.0.1"}},
    }
    with edit_one(DeviceSettingsData, raw, layer="edge") as (ds, d):
        loopbacks = ds.loopback_interfaces
        loopbacks["lo1"] = LoopbackInterface(cidr_ip="10.0.0.2")
        del loopbacks["lo0"]
        assert list(loopbacks) == ["lo1"]
        assert loopbacks["lo1"].cidr_ip == "10.0.0.2"
        with pytest.raises(KeyError):
            del loopbacks["lo0"]
    at = Path((FieldStep("loopbackInterfaces"),))
    edits = d.edits()[UnitKey("deviceSettings", "edge")]
    assert {e.path for e in edits} == {
        at.child(EntryStep("lo0")),
        at.child(EntryStep("lo1")),
    }


def test_a_write_into_an_absent_defaulted_field_creates_it() -> None:
    raw = firewall()
    with profile_edit(raw) as (fw, d):
        ssh = fw.services.ssh
        ssh.enabled = True
        assert fw.services.ssh.enabled is True
    (only,) = d.as_document(FIREWALL).items()
    assert only[0] == "services"
    services = Path((FieldStep("services"),))
    assert all(e.path.steps[:1] == services.steps for e in d.edits()[FIREWALL])


def test_a_refused_write_on_an_absent_default_leaves_it_absent() -> None:
    with profile_edit(firewall()) as (fw, d), pytest.raises(DocumentError):
        fw.services.ssh.enabled = "loud"
    assert d.edits() == {}


def test_reads_in_the_block_see_the_edits_made_before_them() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, _):
        segment = segment_entry(fw, "Global Segment")
        web = items(segment.outbound)["Web"]
        assert fw.syslog_forwarding is False
        fw.syslog_forwarding = True
        assert fw.syslog_forwarding is True
        web.logging_enabled = True
        assert segment.outbound[0].logging_enabled is True
        assert value_of(web).logging_enabled is True
        segment.outbound.append(rule("Mail"))
        assert items(segment.outbound)["Mail"].name == "Mail"


def test_edits_that_cancel_give_no_edits() -> None:
    with profile_edit(firewall(fw_rule("Web"), firewall_enabled=False)) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules.append(rule("Tmp"))
        del items(rules)["Tmp"]
        fw.firewall_enabled = True
        fw.firewall_enabled = False
    assert d.edits() == {}
    assert d.documents() == {}
    assert d.as_document(FIREWALL) == {}


def test_an_untouched_unit_gives_no_edits_and_no_document() -> None:
    qos_raw: Json = {"segments": [{"segment": GLOBAL, "rules": []}]}
    with edit() as d:
        fw = d.unit(FIREWALL, FirewallData[Profile], firewall())
        _ = d.unit(UnitKey("QOS", "profile"), QosData[Profile], qos_raw)
        fw.syslog_forwarding = True
    assert set(d.edits()) == {FIREWALL}
    assert set(d.documents()) == {FIREWALL}
    assert d.documents()[FIREWALL] == {"syslog_forwarding": True}
    assert d.as_document(UnitKey("QOS", "profile")) == {}


def test_a_node_used_after_the_block_raises_draft_closed() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        fw.syslog_forwarding = True
    assert d.closed
    with pytest.raises(DraftClosed):
        _ = fw.syslog_forwarding
    with pytest.raises(DraftClosed):
        fw.syslog_forwarding = False
    with pytest.raises(DraftClosed):
        _ = len(rules)
    with pytest.raises(DraftClosed):
        rules.append(rule("Mail"))
    with pytest.raises(DraftClosed):
        _ = d.unit(UnitKey("QOS", "profile"), QosData[Profile], {})
    assert len(d.edits()[FIREWALL]) == 1


def test_an_exception_in_the_block_gives_no_edits_and_closes() -> None:
    kept: list[Any] = []

    def fails(d: Draft) -> None:
        fw = d.unit(FIREWALL, FirewallData[Profile], firewall())
        kept.append(fw)
        fw.syslog_forwarding = True
        raise LookupError

    with pytest.raises(LookupError), edit() as d:
        fails(d)
    assert d.closed
    assert d.edits() == {}
    assert d.documents() == {}
    with pytest.raises(DraftClosed):
        _ = kept[0].syslog_forwarding


def test_an_object_group_edited_in_a_draft_gives_its_edits() -> None:
    raw: Json = {
        "name": "Hosts",
        "type": "address_group",
        "data": [{"ip": "10.0.0.1", "rule_type": "exact", "mask": "255.255.255.255"}],
    }
    with edit_one(AddressObjectGroup, raw) as (group, d):
        group.description = "lab hosts"
        group.data.append(DomainAddressEntry(domain="example.com"))
        assert len(group.data) == 2
    edits = d.edits()[UnitKey("AddressObjectGroup", None)]
    assert Set(Path((FieldStep("description"),)), ABSENT, "lab hosts") in edits
    assert any(
        isinstance(e, Add) and e.item == {"domain": "example.com"} for e in edits
    )


def test_a_removal_no_document_can_state_is_refused() -> None:
    with profile_edit(firewall(fw_rule("Web"), syslog_forwarding=True)) as (fw, d):
        web = segment_entry(fw, "Global Segment").outbound[0]
        with pytest.raises(DocumentError) as raised:
            del web.name
        assert raised.value.rule == "not_expressible"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web")).child(
            FieldStep("name")
        )
        del fw.syslog_forwarding
        assert fw.syslog_forwarding is False
    assert d.edits() == {
        FIREWALL: (Set(Path((FieldStep("syslog_forwarding"),)), True, False),)  # noqa: FBT003 (a stored value)
    }
    drafted_reads_back(d, firewall(fw_rule("Web"), syslog_forwarding=True))


def stale(raised: pytest.ExceptionInfo[DocumentError], path: Path) -> None:
    assert raised.value.rule == "no_item"
    assert raised.value.path == path
    assert raised.value.data == {"stale": True}


def test_a_positional_node_stays_on_its_item_after_an_insert_before_it() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        second = rules[1]
        rules.insert(0, rule("First"))
        second.logging_enabled = True
        assert [r.logging_enabled for r in rules] == [False, False, True, False]
        assert second.logging_enabled is True
    (replaced,) = d.edits()[FIREWALL]
    assert isinstance(replaced, Replace)
    after = cast("list[dict[str, Json]]", replaced.after)
    assert [i.get("loggingEnabled") for i in after] == [False, None, True, None]


def test_a_keyless_item_node_stays_on_its_item_after_an_insert_before_it() -> None:
    raw: Json = {
        "name": "Hosts",
        "type": "address_group",
        "data": [
            {"ip": "10.0.0.1", "rule_type": "exact", "mask": "255.255.255.255"},
            {"ip": "10.0.0.2", "rule_type": "exact", "mask": "255.255.255.255"},
        ],
    }
    with edit_one(AddressObjectGroup, raw) as (group, _):
        second = cast("Any", group.data[1])
        group.data.insert(0, DomainAddressEntry(domain="example.com"))
        second.mask = "255.255.255.0"
        assert [cast("Any", e).ip for e in group.data[1:]] == ["10.0.0.1", "10.0.0.2"]
        assert cast("Any", group.data[2]).mask == "255.255.255.0"
        assert cast("Any", group.data[1]).mask == "255.255.255.255"


def test_a_repeated_name_node_stays_on_its_item_after_a_move() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, _):
        rules = segment_entry(fw, "Global Segment").outbound
        second = rules[1]
        first = rules[0]
        items(rules).move("Mail", first=True)
        second.logging_enabled = True
        first.match.destination_ip = "10.0.0.9"
        assert [r.logging_enabled for r in rules] == [False, False, True]
        assert rules[1].match.destination_ip == "10.0.0.9"
        assert rules[2].match.destination_ip == "any"


def test_a_node_follows_its_own_rename_then_edits_that_item() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        web = items(rules)["Web"]
        match = web.match
        web.name = "Web2"
        web.logging_enabled = True
        match.destination_ip = "10.0.0.9"
        assert web.name == "Web2"
        assert items(rules)["Web2"].logging_enabled is True
        assert items(rules)["Web2"].match.destination_ip == "10.0.0.9"
        assert "Web" not in items(rules)
    added = next(e for e in d.edits()[FIREWALL] if isinstance(e, Add))
    assert cast("dict[str, Any]", added.item)["name"] == "Web2"
    assert cast("dict[str, Any]", added.item)["loggingEnabled"] is True
    assert cast("dict[str, Any]", added.item)["match"]["dip"] == "10.0.0.9"


def test_a_node_of_a_deleted_item_raises_on_read_and_write() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"), fw_rule("Dns"))
    web_path = OUTBOUND.child(ItemStep("Web"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        web = items(rules)["Web"]
        match = web.match
        mail = items(rules)["Mail"]
        del items(rules)["Web"]
        for read in (lambda: web.logging_enabled, lambda: web.name):
            with pytest.raises(DocumentError) as raised:
                _ = read()
            stale(raised, web_path)
        with pytest.raises(DocumentError) as written:
            web.logging_enabled = True
        stale(written, web_path)
        with pytest.raises(DocumentError) as below:
            _ = match.destination_ip
        stale(below, web_path.child(FieldStep("match")))
        rules[0] = rule("Mail2")
        with pytest.raises(DocumentError) as replaced:
            _ = mail.name
        stale(replaced, OUTBOUND.child(ItemStep("Mail")))
        assert [r.name for r in rules] == ["Mail2", "Dns"]
    assert sorted(names(d.edits()[FIREWALL])) == ["Add", "Remove", "Remove"]


def test_a_child_list_of_a_deleted_item_raises() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, _):
        guest = segment_entry(fw, "Guest")
        outbound = guest.outbound
        del items(fw.segments)["Guest"]
        with pytest.raises(DocumentError) as raised:
            _ = len(outbound)
        stale(
            raised,
            Path((FieldStep("segments"), ItemStep("Guest"), FieldStep("outbound"))),
        )
        with pytest.raises(DocumentError):
            outbound.append(rule("Mail"))


def test_a_map_entry_node_after_its_delete_raises() -> None:
    raw: Json = {
        "segments": [{"segment": GLOBAL}],
        "loopbackInterfaces": {"lo0": {"cidrIp": "10.0.0.1"}},
    }
    lo0 = Path((FieldStep("loopbackInterfaces"), EntryStep("lo0")))
    with edit_one(DeviceSettingsData, raw, layer="edge") as (ds, _):
        loopbacks = ds.loopback_interfaces
        kept = loopbacks["lo0"]
        del loopbacks["lo0"]
        with pytest.raises(DocumentError) as raised:
            _ = kept.cidr_ip
        stale(raised, lo0)
        loopbacks["lo0"] = LoopbackInterface(cidr_ip="10.0.0.9")
        with pytest.raises(DocumentError) as replaced:
            kept.cidr_ip = "10.0.0.3"
        stale(replaced, lo0)
        assert loopbacks["lo0"].cidr_ip == "10.0.0.9"


def test_a_refused_line_leaves_the_copy_and_its_keys_as_they_were(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    change = Locator.change

    def fails_after_defaults(self: Locator, made: Edit) -> None:
        if isinstance(made, Set) and made.path.steps[-1] == FieldStep("enabled"):
            raise EditError(made, "refused for the test")
        change(self, made)

    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules.append(rule("Mail"))
        monkeypatch.setattr(Locator, "change", fails_after_defaults)
        with pytest.raises(EditError):
            fw.services.ssh.enabled = True
        monkeypatch.setattr(Locator, "change", change)
        assert items(rules)["Mail"].name == "Mail"
        items(rules).move("Mail", first=True)
        assert [r.name for r in rules] == ["Mail", "Web"]
    edits = d.edits()[FIREWALL]
    assert all(e.path.steps[0] == FieldStep("segments") for e in edits)


def test_edits_do_not_depend_on_the_order_of_a_rename_and_a_move() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    found: list[tuple[Edit, ...]] = []
    for rename_first in (True, False):
        with profile_edit(copy_json(raw)) as (fw, d):
            rules = segment_entry(fw, "Global Segment").outbound
            web = items(rules)["Web"]
            if rename_first:
                web.name = "Web2"
                items(rules).move("Web2", last=True)
            else:
                items(rules).move("Web", last=True)
                web.name = "Web2"
            web.logging_enabled = True
        found.append(d.edits()[FIREWALL])
    assert found[0] == found[1]
    assert sorted(names(found[0])) == ["Add", "Remove"]


def test_deleting_while_iterating_visits_each_item_once() -> None:
    raw = firewall(*(fw_rule(name) for name in ("A", "B", "C", "D")))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        seen: list[str] = []
        for r in rules:
            seen.append(r.name)
            if r.name in {"A", "C"}:
                del items(rules)[r.name]
        assert seen == ["A", "B", "C", "D"]
        for r in rules:
            del items(rules)[r.name]
        assert len(rules) == 0
    assert names(d.edits()[FIREWALL]) == ["Remove"] * 4


FILTER: Final = uuid.UUID("11111111-1111-4111-8111-111111111111")
BGP_EDGE: Json = {
    "segments": [
        {
            "segment": GLOBAL,
            "bgp": {
                "enabled": True,
                "ASN": "65000",
                "neighbors": [{"neighborIp": "10.0.0.1", "neighborAS": "65001"}],
            },
        }
    ]
}
INBOUND_IDS = Path(
    (
        FieldStep("segments"),
        ItemStep("Global Segment"),
        FieldStep("bgp"),
        FieldStep("neighbors"),
        ItemStep("10.0.0.1"),
        FieldStep("inboundFilter"),
        FieldStep("ids"),
    )
)


def test_a_field_read_from_a_default_object_then_deleted_raises() -> None:
    with edit_one(DeviceSettingsData, copy_json(BGP_EDGE), layer="edge") as (ds, _):
        neighbor = cast("Any", ds.segments[0]).bgp.neighbors[0]
        ids = neighbor.inbound_filter.ids
        ids.append(FILTER)
        assert list(ids) == [FILTER]
        del neighbor.inbound_filter.ids
        with pytest.raises(DocumentError) as read:
            _ = list(ids)
        stale(read, INBOUND_IDS)
        with pytest.raises(DocumentError) as written:
            ids.append("f2")
        stale(written, INBOUND_IDS)


def test_a_node_under_a_default_whose_container_is_written_then_deleted_raises() -> (
    None
):
    with edit_one(DeviceSettingsData, copy_json(BGP_EDGE), layer="edge") as (ds, _):
        neighbor = cast("Any", ds.segments[0]).bgp.neighbors[0]
        ids = neighbor.inbound_filter.ids
        neighbor.inbound_filter = cast("Any", {"ids": [FILTER]})
        assert list(ids) == [FILTER]
        del neighbor.inbound_filter.ids
        with pytest.raises(DocumentError) as read:
            _ = len(ids)
        stale(read, INBOUND_IDS)


@pytest.mark.slow
def test_operations_on_a_2000_rule_list_do_not_rescan_it() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(2000)))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        items(rules)["R0"].logging_enabled = True
        started = time.perf_counter()
        for i in range(50):
            items(rules)[f"R{1000 + i * 7}"].logging_enabled = True
            rules.append(rule(f"New{i}"))
            items(rules).move(f"R{1500 + i}", first=True)
            rules.insert(3, rule(f"Inserted{i}"))
            del items(rules)[f"R{100 + i}"]
        spent = time.perf_counter() - started
    assert spent < 0.5
    assert len(d.edits()[FIREWALL]) > 250


@pytest.mark.slow
def test_writes_beside_a_changed_2000_hub_list_do_not_restate_it() -> None:
    hubs: list[Json] = [
        {"name": f"H{i}", "type": "edgeHub", "logicalId": str(uuid.UUID(int=i + 1))}
        for i in range(2000)
    ]
    vpn: Json = {"enabled": True, "edgeToEdgeHub": {"enabled": True, "vpnHubs": hubs}}
    segment: Json = {"segmentId": 0, "name": "S0", "type": "REGULAR"}
    raw: Json = {"segments": [{"segment": segment, "vpn": vpn}]}
    with edit_one(DeviceSettingsData, raw, layer="profile") as (ds, _):
        entry = ds.segments[0].vpn.hub_edges
        del items(entry.vpn_hubs)["H0"]
        started = time.perf_counter()
        for i in range(50):
            entry.enabled = i % 2 == 1
        spent = time.perf_counter() - started
    assert spent < 1


def drafted_reads_back(d: Draft, raw: Json) -> None:
    root = schema_of(FirewallData[Profile])
    scope = Scope("profile", "firewall")
    reading = read_document(root, d.as_document(FIREWALL), raw, ctx=Context(scope))
    assert plan_edits(root, raw, reading, scope) == d.edits().get(FIREWALL, ())


def rule_place() -> Place:
    root = schema_of(FirewallData[Profile])
    segments = field_place(root_place(root), root.field("segments"))
    segment = item_place(segments, ItemStep("Global Segment"))
    entry = cast("Object", cast("List", segments.node).item)
    outbound = field_place(segment, entry.field("outbound"))
    return item_place(outbound, ItemStep("Mail"))


def partial(name: str) -> FirewallOutboundRule:
    return FirewallOutboundRule.model_validate(fw_rule(name, match={"dip": "10.0.0.1"}))


def test_an_appended_partial_rule_is_completed_as_its_document_reads_it() -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        rules = segment_entry(fw, "Global Segment").outbound
        rules.append(partial("Mail"))
        rules.insert(0, partial("First"))
        _ = items(rules).add(partial("Dns"), before="Web")
        rules.extend([partial("Ntp")])
        held = value_of(rules[-1])
        assert held.name == "Ntp"
    template = cast("dict[str, Json]", template_for(rule_place(), PROFILE_FW))
    added = [e.item for e in d.edits()[FIREWALL] if isinstance(e, Add)]
    assert len(added) == 4
    for item in added:
        assert is_dict(item)
        assert set(template) <= set(item)
    drafted_reads_back(d, raw)


def test_a_partial_rule_put_in_place_of_another_is_completed() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"))
    with profile_edit(raw) as (fw, d):
        segment_entry(fw, "Global Segment").outbound[0] = partial("Www")
    template = cast("dict[str, Json]", template_for(rule_place(), PROFILE_FW))
    (added,) = (e for e in d.edits()[FIREWALL] if isinstance(e, Add))
    assert is_dict(added.item)
    assert set(template) <= set(added.item)
    drafted_reads_back(d, raw)


def test_a_deprecated_choice_value_is_refused_at_the_line() -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Profile], raw, layer="profile") as (q, d):
        route = items(segment_entry(q, "Global Segment").rules)["a"].action
        cfg = route.edge_to_cloud_route_action.route_cfg
        with pytest.raises(DocumentError) as raised:
            cfg.backhaul_edges_auto_selection = True
        at = SEGMENT.child(FieldStep("rules")).child(ItemStep("a"))
        for step in ("action", "edge2CloudRouteAction", "routeCfg", AUTO_HUBS):
            at = at.child(FieldStep(step))
        assert raised.value.rule == "deprecated"
        assert raised.value.path == at
        assert cfg.backhaul_edges_auto_selection is False
    assert d.edits() == {}


def test_a_list_of_layered_items_set_whole_gives_its_edits() -> None:
    raw: Json = {"segments": [{"segment": GLOBAL, "rules": []}]}
    guest = QosSegment[Profile].model_validate({"segment": GUEST, "rules": []})
    with edit_one(QosData[Profile], raw, layer="profile") as (qos, d):
        qos.segments = [guest]
    assert sorted(type(e).__name__ for e in d.edits()[QOS_PROFILE]) == ["Add", "Remove"]
    root = schema_of(QosData[Profile])
    scope = Scope("profile", "QOS")
    reading = read_document(root, d.as_document(QOS_PROFILE), raw, ctx=Context(scope))
    assert plan_edits(root, raw, reading, scope) == d.edits()[QOS_PROFILE]


def test_a_rename_no_lasting_id_ties_is_a_new_item_completed_as_it_reads() -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        web = segment_entry(fw, "Global Segment").outbound[0]
        web.name = "Mail"
        web.logging_enabled = True
    edits = d.edits()[FIREWALL]
    assert names(edits) == ["Remove", "Add"]
    added = cast("Add", edits[1]).item
    assert cast("dict[str, Any]", added)["match"] != {}
    assert cast("dict[str, Any]", added)["loggingEnabled"] is True
    drafted_reads_back(d, raw)


def test_a_whole_list_set_completes_its_new_items_as_the_document_reads_them() -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        segment_entry(fw, "Global Segment").outbound = [rule("Web"), rule("Mail")]
    edits = d.edits()[FIREWALL]
    assert names(edits) == ["Add"]
    assert cast("dict[str, Any]", cast("Add", edits[0]).item)["match"] != {}
    drafted_reads_back(d, raw)


def test_a_field_set_dropping_a_key_with_a_default_holds_the_default() -> None:
    raw: Json = {"serviceRateLimit": {"inputType": "percent", "value": 0}}
    with edit_one(QosData[Profile], raw, layer="profile") as (qos, d):
        qos.service_rate_limit = ServiceRateLimit.model_validate(
            {"inputType": "percent"}
        )
    value = Path((FieldStep("serviceRateLimit"), FieldStep("value")))
    assert d.edits() == {QOS_PROFILE: (Set(value, 0, 1),)}


def test_a_changed_value_fixed_once_stored_is_refused_at_the_line() -> None:
    segment: Json = {"name": "x", "segmentId": 3}
    raw: Json = {"segments": [{"segment": segment, "outbound": []}]}
    with profile_edit(raw) as (fw, d):
        with pytest.raises(DocumentError) as raised:
            fw.segments[0].segment.name = "y"
        assert raised.value.rule == "not_expressible"
        assert raised.value.data == {"kind": "a_changed_value_fixed_once_stored"}
        assert raised.value.path == Path(
            (FieldStep("segments"), ItemStep("x"), FieldStep("segment"))
        ).child(FieldStep("name"))
    assert d.edits() == {}


def test_an_added_item_the_stored_list_holds_by_id_is_refused_where_unstatable() -> (
    None
):
    raw: Json = {"segments": [{"segment": {"name": "a", "segmentId": 0}}]}
    added = QosSegment[Profile].model_validate(
        {"segment": {"name": "b", "segmentId": 0}}
    )
    with edit_one(QosData[Profile], raw, layer="profile") as (qos, d):
        del items(qos.segments)["a"]
        with pytest.raises(DocumentError) as raised:
            qos.segments.append(added)
        assert raised.value.rule == "not_expressible"
        assert raised.value.path == Path(
            (FieldStep("segments"), ItemStep("a"), FieldStep("segment"))
        ).child(FieldStep("name"))
    assert names(d.edits()[QOS_PROFILE]) == ["Remove"]


def test_an_item_replaced_by_one_of_the_same_key_reads_as_its_document_states() -> None:
    cos: Json = {"realtime": {"high": {"value": 0}, "normal": {"value": 0}}}
    raw: Json = {"segments": [{"segment": {"name": "a"}, "cosMapping": cos}]}
    given = QosSegment[Profile].model_validate(
        {"segment": {"name": "a"}, "cosMapping": {}}
    )
    with edit_one(QosData[Profile], raw, layer="profile") as (qos, d):
        qos.segments[0] = given
    root, scope = schema_of(QosData[Profile]), Scope("profile", "QOS")
    reading = read_document(root, d.as_document(QOS_PROFILE), raw, ctx=Context(scope))
    assert plan_edits(root, raw, reading, scope) == d.edits()[QOS_PROFILE]


EDGE_QOS = UnitKey("QOS", "edge")


@pytest.mark.parametrize("route_type", ["edge2Cloud", "edge2Edge"])
def test_a_route_type_set_on_a_stored_rule_reads_back_as_exact_json(
    route_type: RouteType,
) -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (q, d):
        rule_a = items(segment_entry(q, "Global Segment").rules)["a"]
        rule_a.action.route_type = route_type
        held = value_of(rule_a.action).model_dump(by_alias=True, exclude_unset=True)
        assert held["edge2DataCenterRouteAction"] == {"routeCfg": {}}
    c6_holds(d, EDGE_QOS, schema_of(QosData[Edge]), raw, {})


def test_a_route_type_set_on_an_added_rule_reads_back_as_exact_json() -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (q, d):
        rules = segment_entry(q, "Global Segment").rules
        rules.append(value_of(rules[0]).model_copy(update={"name": "b"}))
        items(rules)["b"].action.route_type = "edge2Cloud"
    c6_holds(d, EDGE_QOS, schema_of(QosData[Edge]), raw, {})


def test_a_field_set_beside_a_route_type_keeps_the_rule_read_back() -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (q, d):
        rule_a = items(segment_entry(q, "Global Segment").rules)["a"]
        rule_a.action.route_type = "edge2Cloud"
        rule_a.match.source_ip = "10.0.0.1"
    c6_holds(d, EDGE_QOS, schema_of(QosData[Edge]), raw, {})


@pytest.mark.parametrize("back", ["to_its_id", "by_a_delete"])
def test_a_segment_id_changed_and_changed_back_reads_over_its_stored_segment(
    back: str,
) -> None:
    raw = firewall(fw_rule("Web"))
    with profile_edit(raw) as (fw, d):
        segment = items(fw.segments)["Global Segment"].segment
        segment.segment_id = 5
        if back == "to_its_id":
            segment.segment_id = 0
        else:
            del segment.segment_id
    c6_holds(d, FIREWALL, schema_of(FirewallData[Profile]), raw, None)


def test_a_field_set_on_an_added_rule_reads_back_as_its_document_builds_it() -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Profile], raw, layer="profile") as (q, d):
        rules = segment_entry(q, "Global Segment").rules
        rules.append(value_of(rules[0]).model_copy(update={"name": "b"}))
        items(rules)["b"].action.edge_to_edge_route_action.link_policy = "auto"
    c6_holds(d, QOS_PROFILE, schema_of(QosData[Profile]), raw, None)


def test_a_rule_field_set_in_a_segment_whose_id_changed_reads_back() -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Profile], raw, layer="profile") as (q, d):
        segment = items(q.segments)["Global Segment"]
        segment.segment.segment_id = 7
        route = items(segment.rules)["a"].action.edge_to_edge_route_action
        route.link_policy = "auto"
    c6_holds(d, QOS_PROFILE, schema_of(QosData[Profile]), raw, None)


def refuses(*_: object) -> Json:
    raise DocumentError(Path(()), "invalid")


def test_a_refused_whole_read_of_a_stored_rule_rolls_its_write_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = qos(target_rule("a"))
    with edit_one(QosData[Edge], raw, layer="edge", profile={}) as (q, d):
        rule_a = items(segment_entry(q, "Global Segment").rules)["a"]
        monkeypatch.setattr(draft_module, "read_item", refuses)
        with pytest.raises(DocumentError) as raised:
            rule_a.action.route_type = "edge2Cloud"
        assert raised.value.rule == "invalid"
    assert EDGE_QOS not in d.edits()
    assert d.working(EDGE_QOS) == raw


def test_a_refused_whole_read_of_an_added_rule_rolls_its_write_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw = qos(target_rule("a"))

    def appended(q: Any) -> None:
        rules = segment_entry(q, "Global Segment").rules
        rules.append(value_of(rules[0]).model_copy(update={"name": "b"}))

    with edit_one(QosData[Profile], raw, layer="profile") as (q, only):
        appended(q)
    with edit_one(QosData[Profile], raw, layer="profile") as (q, d):
        appended(q)
        monkeypatch.setattr(draft_module, "read_added", refuses)
        route = items(segment_entry(q, "Global Segment").rules)["b"].action
        with pytest.raises(DocumentError) as raised:
            route.edge_to_edge_route_action.link_policy = "auto"
        assert raised.value.rule == "invalid"
    assert d.edits() == only.edits()
    assert d.working(QOS_PROFILE) == only.working(QOS_PROFILE)


@pytest.mark.parametrize("how", ["extend", "+="])
def test_a_refused_item_of_an_extend_leaves_the_list_as_it_was(how: str) -> None:
    raw: Json = {"segments": [{"segment": {"name": "a", "segmentId": 0}}]}
    new = QosSegment[Profile].model_validate({"segment": {"name": "c", "segmentId": 5}})
    taken = QosSegment[Profile].model_validate(
        {"segment": {"name": "b", "segmentId": 0}}
    )
    with edit_one(QosData[Profile], raw, layer="profile") as (qos, d):
        del items(qos.segments)["a"]

        def grow() -> None:
            if how == "extend":
                qos.segments.extend([new, taken])
            else:
                qos.segments += [new, taken]

        with pytest.raises(DocumentError) as raised:
            grow()
        assert raised.value.rule == "not_expressible"
        assert raised.value.path == Path(
            (FieldStep("segments"), ItemStep("a"), FieldStep("segment"))
        ).child(FieldStep("name"))
        assert list(qos.segments) == []
    assert names(d.edits()[QOS_PROFILE]) == ["Remove"]


def test_a_marker_is_not_a_view_attribute_and_a_draft_setting_it_is_refused() -> None:
    raw: Json = {"segments": [{"segment": GLOBAL, "bfd": {"override": False}}]}
    with edit_one(DeviceSettingsData, raw, layer="edge") as (ds, d):
        bfd = cast("Any", ds.segments[0]).bfd
        with pytest.raises(AttributeError):
            _ = bfd.override
        with pytest.raises(DocumentError) as raised:
            bfd.override = True
        assert raised.value.rule == "marker_stated"
        with pytest.raises(DocumentError) as deleted:
            del bfd.override
        assert deleted.value.rule == "marker_stated"
    assert d.edits() == {}


def saved(d: Draft, key: UnitKey, raw: Json) -> set[tuple[str, Step]]:
    scope = Scope(key.layer, key.module)
    found = save_refusals(key.module, scope, raw, d.as_document(key))
    return {(f.rule, f.path.steps[-1]) for f in found}


def broken(raised: pytest.ExceptionInfo[DocumentError]) -> tuple[Json, Step]:
    assert raised.value.rule == "rule_broken"
    return raised.value.data["rule"], raised.value.path.steps[-1]


def test_removing_an_address_of_the_rules_own_family_is_refused_at_the_line() -> None:
    raw = firewall(fw_rule("Web", match={"ipVersion": "IPv6", "sipV6": "fd00::1"}))
    with profile_edit(raw) as (fw, d), pytest.raises(DocumentError) as raised:
        del items(fw.segments[0].outbound)["Web"].match.source_ip_v6
    assert broken(raised) == ("active_field_missing", FieldStep("sipV6"))
    assert d.edits() == {}


def test_removing_an_own_family_address_the_rule_does_not_hold_changes_nothing() -> (
    None
):
    raw = firewall(fw_rule("Web", match={"ipVersion": "IPv6"}))
    with profile_edit(raw) as (fw, d):
        del items(fw.segments[0].outbound)["Web"].match.source_ip_v6
    assert d.edits() == {}


def test_removing_an_address_of_a_rule_with_no_family_is_refused_at_the_line() -> None:
    raw = firewall(fw_rule("Web", match={"ipVersion": None, "sipV6": "fd00::1"}))
    with profile_edit(raw) as (fw, d), pytest.raises(DocumentError) as raised:
        del items(fw.segments[0].outbound)["Web"].match.source_ip_v6
    assert broken(raised) == ("active_field_missing", FieldStep("sipV6"))
    assert d.edits() == {}


def test_removing_an_address_of_the_other_family_is_a_removal() -> None:
    raw = firewall(fw_rule("Web", match={"ipVersion": "IPv4", "sipV6": "fd00::1"}))
    with profile_edit(raw) as (fw, d):
        del items(fw.segments[0].outbound)["Web"].match.source_ip_v6
    sip_v6 = OUTBOUND.child(ItemStep("Web")).child(FieldStep("match"))
    assert d.edits() == {
        FIREWALL: (Set(sip_v6.child(FieldStep("sipV6")), "fd00::1", ABSENT),)
    }
    assert saved(d, FIREWALL, raw) == set()


def test_setting_an_address_of_the_other_family_is_refused_at_the_line() -> None:
    raw = firewall(fw_rule("Web", match={"sip": "any", "dip": "any"}))
    with profile_edit(raw) as (fw, d), pytest.raises(DocumentError) as raised:
        items(fw.segments[0].outbound)["Web"].match.source_ip_v6 = "fd00::1"
    assert broken(raised) == ("other_family", FieldStep("sipV6"))
    assert d.edits() == {}


def test_a_match_without_the_rules_own_family_addresses_is_refused_at_the_line() -> (
    None
):
    raw = firewall(fw_rule("Web", match={"sip": "any", "dip": "any", "proto": 6}))
    with profile_edit(raw) as (fw, d):
        rule = items(fw.segments[0].outbound)["Web"]
        with pytest.raises(DocumentError) as raised:
            rule.match = OutboundRuleMatch.model_validate({})
    assert broken(raised) == ("active_field_missing", FieldStep("dip"))
    assert d.edits() == {}


def mixed_rule() -> Json:
    held = cast("dict[str, Any]", copy_json(target_rule("a")))
    held["match"] = {**held.get("match", {}), "ipVersion": "IPv4v6"}
    off = {"sourceIp": "no", "destIp": "no"}
    held["action"] = {**held.get("action", {}), "nat": off, "natV6": off}
    return qos(held)


def test_a_nat_field_set_on_a_mixed_rule_is_refused_at_the_line() -> None:
    with edit_one(QosData[Profile], mixed_rule(), layer="profile") as (q, d):
        nat = items(segment_entry(q, "Global Segment").rules)["a"].action.nat
        with pytest.raises(DocumentError) as raised:
            nat.source_ip = "192.0.2.1"
        assert nat.source_ip == "no"
    assert broken(raised) == ("not_applied", FieldStep("sourceIp"))
    assert d.edits() == {}


def test_a_nat_field_set_to_no_over_a_held_nat_address_is_taken() -> None:
    held = cast("dict[str, Any]", mixed_rule())
    held["segments"][0]["rules"][0]["action"]["nat"] = {
        "sourceIp": "192.0.2.1",
        "destIp": "192.0.2.2",
    }
    with edit_one(QosData[Profile], held, layer="profile") as (q, d):
        nat = items(segment_entry(q, "Global Segment").rules)["a"].action.nat
        nat.destination_ip = "no"
    nat_path = (
        SEGMENT.child(FieldStep("rules"))
        .child(ItemStep("a"))
        .child(FieldStep("action"))
        .child(FieldStep("nat"))
    )
    assert d.edits() == {
        QOS_PROFILE: (Set(nat_path.child(FieldStep("destIp")), "192.0.2.2", "no"),)
    }
    assert saved(d, QOS_PROFILE, held) == set()


def test_another_nat_address_over_a_held_one_is_refused_at_the_line() -> None:
    held = cast("dict[str, Any]", mixed_rule())
    held["segments"][0]["rules"][0]["action"]["nat"] = {
        "sourceIp": "192.0.2.1",
        "destIp": "no",
    }
    with edit_one(QosData[Profile], held, layer="profile") as (q, d):
        nat = items(segment_entry(q, "Global Segment").rules)["a"].action.nat
        with pytest.raises(DocumentError) as raised:
            nat.source_ip = "192.0.2.9"
    assert broken(raised) == ("not_applied", FieldStep("sourceIp"))
    assert d.edits() == {}


def test_a_pre_nat_flag_set_on_a_mixed_rule_is_refused_at_the_line() -> None:
    with edit_one(QosData[Profile], mixed_rule(), layer="profile") as (q, d):
        match = items(segment_entry(q, "Global Segment").rules)["a"].match
        with pytest.raises(DocumentError) as raised:
            match.source_ip_pre_nat_enabled = 1
    assert broken(raised) == ("not_applied", FieldStep("sip_prenat_enabled"))
    assert d.edits() == {}


def test_a_line_moving_a_rule_with_a_nat_address_to_both_families_resets_it() -> None:
    held = cast("dict[str, Any]", mixed_rule())
    rule = held["segments"][0]["rules"][0]
    rule["match"]["ipVersion"] = "IPv4"
    for key in ("sipV6", "dipV6", "sip_prenat_enabledV6", "dip_prenat_enabledV6"):
        rule["match"].pop(key, None)
    rule["match"].update(
        sip="any", dip="any", sip_prenat_enabled=0, dip_prenat_enabled=0
    )
    rule["action"].pop("natV6")
    rule["action"]["nat"] = {"sourceIp": "192.0.2.1", "destIp": "no"}
    with edit_one(QosData[Profile], held, layer="profile") as (q, d):
        match = items(segment_entry(q, "Global Segment").rules)["a"].match
        match.ip_version = "IPv4v6"
    (moved,) = rules_of(d.working(QOS_PROFILE))
    off = {"sourceIp": "no", "destIp": "no"}
    assert (at(moved, "action.nat"), at(moved, "action.natV6")) == (off, off)
    assert at(moved, "match.sipV6") == "any"
    assert at(moved, "match.sip_prenat_enabledV6") == 0
    assert saved(d, QOS_PROFILE, held) == set()
