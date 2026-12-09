from typing import Final, cast

import pytest
import ui_bases
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.engine.configuration import judge_save
from pyvelo.engine.document import Context, plan_edits, read_document
from pyvelo.engine.export import named
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import Repair, repair_document, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

FW: Final = schema_of(MODULE_ROOTS["firewall"])
PROFILE: Final = Scope("profile", "firewall")
EDGE: Final = Scope("edge", "firewall")
ANCHORED: Final = "networkProtectionSettingsV6"
CHILDREN: Final = [
    *(
        (settings, attacks)
        for settings in ("networkProtectionSettings", "networkProtectionSettingsV6")
        for attacks in ("tcpBasedAttacks", "icmpBasedAttacks", "ipBasedAttacks")
    ),
    *(("services", s) for s in ("ssh", "snmp", "localUi", "console", "post")),
]


def _template(holder: str) -> dict[str, Json]:
    return cast("dict[str, Json]", module_template_value("firewall", holder))


def _missing(holder: str, child: str) -> dict[str, Json]:
    held: Json = {k: v for k, v in _template(holder).items() if k != child}
    return {holder: held}


def _found(stored: Json, scope: Scope) -> list[Repair]:
    return [r for r in stored_repairs(FW, stored, scope) if r.kind == "default_missing"]


def _repaired(stored: Json, scope: Scope) -> Json:
    found = _found(stored, scope)
    reading = read_document(FW, repair_document(FW, found), stored, ctx=Context(scope))
    assert plan_edits(FW, stored, reading, scope) != ()
    return reading.value


def _plans_nothing(stored: Json, scope: Scope) -> None:
    document = named(FW, stored, scope)
    reading = read_document(FW, document, stored, ctx=Context(scope))
    assert plan_edits(FW, stored, reading, scope) == ()


@pytest.mark.parametrize(("holder", "child"), CHILDREN)
def test_a_profile_missing_a_child_the_template_holds_is_repaired_to_hold_it(
    holder: str, child: str
) -> None:
    stored = _missing(holder, child)
    (found,) = _found(stored, PROFILE)
    assert found.path == Path((FieldStep(holder), FieldStep(child)))
    assert found.reason == {"field": child}
    repaired = _repaired(stored, PROFILE)
    fixed = cast("dict[str, dict[str, Json]]", repaired)
    assert fixed[holder][child] == _template(holder)[child]
    assert _found(repaired, PROFILE) == []
    _plans_nothing(repaired, PROFILE)


@pytest.mark.parametrize(("holder", "child"), CHILDREN)
def test_an_edge_copy_missing_a_child_is_repaired_and_an_inheriting_one_is_not(
    holder: str, child: str
) -> None:
    anchor = "networkProtectionSettings"
    group: dict[str, Json] = {anchor: _template(anchor)} if holder == ANCHORED else {}
    stored = {**group, **_missing(holder, child)}
    repaired = _repaired(stored, EDGE)
    fixed = cast("dict[str, dict[str, Json]]", repaired)
    assert fixed[holder][child] == _template(holder)[child]
    assert _found(repaired, EDGE) == []
    inheriting: dict[str, Json] = (
        {**stored, anchor: None} if holder == ANCHORED else {holder: None}
    )
    assert _found(inheriting, EDGE) == []


def test_a_left_out_child_reads_as_the_templates_value() -> None:
    stored = _missing("networkProtectionSettings", "icmpBasedAttacks")
    _plans_nothing(stored, PROFILE)
    stated: Json = {
        "networkProtectionSettings": {
            "icmpBasedAttacks": _template("networkProtectionSettings")[
                "icmpBasedAttacks"
            ]
        }
    }
    reading = read_document(FW, stated, stored, ctx=Context(PROFILE))
    assert plan_edits(FW, stored, reading, PROFILE) == ()


def test_a_pin_below_a_value_that_reads_the_same_is_still_written() -> None:
    stored: Json = {"services": {"loggingEnabled": False}}
    document: Json = {"services": {"console": {"_pin": {"enabled": False}}}}
    reading = read_document(FW, document, stored, ctx=Context(PROFILE))
    assert reading.value == {
        "services": {"loggingEnabled": False, "console": {"enabled": False}}
    }


def test_a_child_lacking_a_key_its_default_holds_is_exported_not_trimmed() -> None:
    held: Json = {"enabled": False, "portNumber": 80}
    stored: Json = {"services": {"loggingEnabled": True, "localUi": held}}
    document = named(FW, stored, PROFILE)
    shown = cast("dict[str, dict[str, Json]]", document)
    assert shown["services"]["local_ui"] == {"enabled": False, "port_number": 80}
    elsewhere: Json = {"services": {"loggingEnabled": True}}
    reading = read_document(FW, document, elsewhere, ctx=Context(PROFILE))
    assert reading.value == stored


DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
DS_PROFILE: Final = Scope("profile", "deviceSettings")
GLOBAL: Final[Json] = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
PROVIDERS: Final = ("primaryProvider", "backupProvider", "privateProviders")


def _dns(**held: Json) -> Json:
    dns: dict[str, Json] = {k: {"ref": f"deviceSettings:dns:{k}"} for k in PROVIDERS}
    entry = ui_bases.ui_segment_entry("deviceSettings", GLOBAL)
    entry["dns"] = {**entry["dns"], **dns, **held}
    return {"segments": [entry]}


@pytest.mark.parametrize("key", PROVIDERS)
def test_a_dns_provider_stored_as_an_empty_list_is_repaired_to_its_ref(
    key: str,
) -> None:
    stored = _dns(**{key: []})
    found = [r for r in stored_repairs(DS, stored, DS_PROFILE) if r.kind == "old_form"]
    assert [r.reason for r in found] == [{"held": []}]
    reading = read_document(
        DS, repair_document(DS, found), stored, ctx=Context(DS_PROFILE)
    )
    assert plan_edits(DS, stored, reading, DS_PROFILE) != ()
    assert reading.value == _dns()
    assert stored_repairs(DS, reading.value, DS_PROFILE) == ()
    document = named(DS, reading.value, DS_PROFILE)
    again = read_document(DS, document, reading.value, ctx=Context(DS_PROFILE))
    assert plan_edits(DS, reading.value, again, DS_PROFILE) == ()


DS_EDGE: Final = Scope("edge", "deviceSettings")
DHCP_OFF: Final[dict[str, Json]] = {
    "baseDhcpAddr": "",
    "enabled": False,
    "leaseTimeSeconds": 3600,
    "numDhcpAddr": 0,
    "options": [],
    "staticReserved": 10,
}
POOL: Final[dict[str, Json]] = {"baseDhcpAddr": 13, "numDhcpAddr": 10}


def _routed(dhcp: dict[str, Json] | None = None) -> dict[str, Json]:
    routed: dict[str, Json] = {"name": "GE3", "segmentId": 0, "override": True}
    if dhcp is not None:
        routed["dhcpServer"] = dhcp
    return {"segments": [{"segment": GLOBAL}], "routedInterfaces": [routed]}


def _dhcp_of(value: Json) -> Json:
    held = cast("dict[str, list[dict[str, Json]]]", value)
    return held["routedInterfaces"][0].get("dhcpServer")


def _judged(stored: Json, end: Json) -> set[tuple[str, str]]:
    found = judge_save("edge", {"deviceSettings": stored}, {"deviceSettings": end})
    return {(f.rule, f.severity) for f in found}


def test_a_complete_document_leaving_out_a_dhcp_server_reads_it_disabled() -> None:
    stored = _routed({**DHCP_OFF, **POOL, "enabled": True})
    document = cast("dict[str, list[dict[str, Json]]]", named(DS, stored, DS_EDGE))
    del document["routed_interfaces"][0]["dhcp_server"]
    reading = read_document(DS, cast("Json", document), stored, ctx=Context(DS_EDGE))
    assert _dhcp_of(reading.value) == DHCP_OFF


def test_a_stored_disabled_dhcp_server_exports_to_absent_and_plans_nothing() -> None:
    stored = _routed(DHCP_OFF)
    document = cast("dict[str, list[dict[str, Json]]]", named(DS, stored, DS_EDGE))
    assert "dhcp_server" not in document["routed_interfaces"][0]
    reading = read_document(DS, cast("Json", document), stored, ctx=Context(DS_EDGE))
    assert plan_edits(DS, stored, reading, DS_EDGE) == ()


@pytest.mark.parametrize("stored_dhcp", [None, DHCP_OFF], ids=["absent", "disabled"])
def test_turning_a_dhcp_server_on_without_a_pool_is_refused(
    stored_dhcp: dict[str, Json] | None,
) -> None:
    stored = _routed(stored_dhcp)
    document: Json = {
        "routedInterfaces": [{"name": "GE3", "dhcpServer": {"enabled": True}}]
    }
    reading = read_document(DS, document, stored, ctx=Context(DS_EDGE))
    assert _judged(stored, reading.value) == {
        ("dhcp_server_enabled_needs_pool", "refusal")
    }


def test_turning_a_dhcp_server_on_with_a_pool_is_valid() -> None:
    stored = _routed(DHCP_OFF)
    turned: Json = {"enabled": True, **POOL}
    document: Json = {"routedInterfaces": [{"name": "GE3", "dhcpServer": turned}]}
    reading = read_document(DS, document, stored, ctx=Context(DS_EDGE))
    assert _judged(stored, reading.value) == set()


def test_an_edit_leaving_a_stored_enabled_empty_dhcp_server_on_refuses_nothing() -> (
    None
):
    stored = _routed({**DHCP_OFF, "enabled": True})
    lease: Json = {"leaseTimeSeconds": 7200}
    document: Json = {"routedInterfaces": [{"name": "GE3", "dhcpServer": lease}]}
    reading = read_document(DS, document, stored, ctx=Context(DS_EDGE))
    assert _dhcp_of(reading.value) == {**DHCP_OFF, "enabled": True, **lease}
    assert _judged(stored, reading.value) == {
        ("dhcp_server_enabled_needs_pool", "warning")
    }
