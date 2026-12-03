import time
import uuid
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData, QosData
from pyvelo.client.models.configuration.device_settings.root import LoopbackInterface
from pyvelo.client.models.configuration.firewall import FirewallOutboundRule
from pyvelo.client.models.enterprise import DomainAddressEntry
from pyvelo.client.schemas.enterprise import AddressObjectGroup
from pyvelo.core.layers import Edge, Profile
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set
from pyvelo.engine.draft import Draft, DraftClosed, UnitKey, edit, edit_one
from pyvelo.engine.json import ABSENT, Json, copy_json
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.records import DocumentError
from pyvelo.engine.views import items, value_of

GLOBAL: Json = {"segmentId": 0, "name": "Global Segment"}
GUEST: Json = {"segmentId": 1, "name": "Guest"}
SEGMENT = Path((FieldStep("segments"), ItemStep("Global Segment")))
OUTBOUND = SEGMENT.child(FieldStep("outbound"))
FIREWALL = UnitKey("firewall", "profile")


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
        web = fw.segment("Global Segment").outbound[0]
        with pytest.raises(DocumentError) as raised:
            web.logging_enabled = "loud"
        assert raised.value.rule == "invalid"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web")).child(
            FieldStep("loggingEnabled")
        )
        assert raised.value.data["errors"]
        with pytest.raises(DocumentError) as appended:
            fw.segment("Global Segment").outbound.append(cast("Any", {"name": 3}))
        assert appended.value.rule == "invalid"
        assert appended.value.path == OUTBOUND
        assert web.logging_enabled is False
        assert len(fw.segment("Global Segment").outbound) == 1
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
        web = fw.segment("Global Segment").outbound[0]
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
        rules = fw.segment("Global Segment").outbound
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
    assert [e.item for e in edits if isinstance(e, Add)] == [
        fw_rule(name) for name in ("First", "Before Mail", "Last")
    ]


def test_adding_an_item_whose_key_exists_is_refused() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        rules = fw.segment("Global Segment").outbound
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
        rules = items(fw.segment("Global Segment").outbound)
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
        rules = items(fw.segment("Global Segment").outbound)
        with pytest.raises(DocumentError) as raised:
            rules.move("Web", first=True)
        assert raised.value.rule == "several_items"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web"))
    assert d.edits() == {}


def test_a_positional_replace_and_delete() -> None:
    raw = firewall(fw_rule("Web"), fw_rule("Mail"), fw_rule("Dns"))
    with profile_edit(raw) as (fw, d):
        rules = fw.segment("Global Segment").outbound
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
    assert [e.item for e in edits if isinstance(e, Add)] == [fw_rule("Www")]


def test_list_plus_equals_adds_the_items_once() -> None:
    with profile_edit(firewall(fw_rule("Web"))) as (fw, d):
        segment = fw.segment("Global Segment")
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
        segment = fw.segment("Global Segment")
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
        rules = fw.segment("Global Segment").outbound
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
        rules = fw.segment("Global Segment").outbound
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
        web = fw.segment("Global Segment").outbound[0]
        with pytest.raises(DocumentError) as raised:
            del web.name
        assert raised.value.rule == "not_expressible"
        assert raised.value.path == OUTBOUND.child(ItemStep("Web")).child(
            FieldStep("name")
        )
        del fw.syslog_forwarding
        assert fw.syslog_forwarding is False
    assert d.edits() == {
        FIREWALL: (Set(Path((FieldStep("syslog_forwarding"),)), True, ABSENT),)  # noqa: FBT003 (a stored value)
    }


@pytest.mark.slow
def test_operations_on_a_5000_rule_list_do_not_rescan_it() -> None:
    raw = firewall(*(fw_rule(f"R{i}") for i in range(5000)))
    with profile_edit(raw) as (fw, d):
        rules = fw.segment("Global Segment").outbound
        items(rules)["R0"].logging_enabled = True
        started = time.perf_counter()
        for i in range(50):
            items(rules)[f"R{1000 + i * 7}"].logging_enabled = True
            rules.append(rule(f"New{i}"))
            items(rules).move(f"R{4000 + i}", first=True)
            rules.insert(3, rule(f"Inserted{i}"))
            del items(rules)[f"R{100 + i}"]
        spent = time.perf_counter() - started
    assert spent < 0.5
    assert len(d.edits()[FIREWALL]) > 250
