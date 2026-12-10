from typing import Final, cast

import pytest
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.engine.document import Context, target
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

FIREWALL: Final = schema_of(FirewallData)
EDGE: Final = Scope("edge", "firewall")
SECTIONS: Final = (
    "services",
    "networkProtectionSettings",
    "networkProtectionSettingsV6",
    "statefulFirewallSettings",
    "statefulFirewallSettingsV6",
    "securityFeatures",
    "etm",
)
DEAD: Final = {"icmp"}
FLOWS: Final[Json] = {
    "establishedTcpFlowTimeout": 100,
    "nonEstablishedTcpFlowTimeout": 101,
    "udpFlowTimeout": 102,
    "otherFlowTimeout": 103,
}
PROTECTION: Final[Json] = {
    "denylistDuration": 20,
    "newConnectionThreshold": 50,
    "denylist": True,
    "detectionTime": 20,
    "tcpBasedAttacksEnabled": True,
    "tcpBasedAttacks": {
        "invalidFlags": True,
        "enableLand": True,
        "enableSynFragment": True,
    },
    "icmpBasedAttacksEnabled": True,
    "icmpBasedAttacks": {"enablePingOfDeath": False, "enableFragment": True},
    "ipBasedAttacksEnabled": True,
    "ipBasedAttacks": {"enableUnknownProtocol": True, "enableInsecureOptions": True},
    "tcpHalfOpenThresholdEnabled": True,
}
FEATURES: Final[Json] = {
    "idpsEnabled": True,
    "urlFilteringEnabled": True,
    "maliciousIpFilteringEnabled": True,
}
PROFILE: Final[dict[str, Json]] = {
    "firewall_enabled": True,
    "stateful_firewall_enabled": True,
    "atp_enabled": True,
    "services": {
        "loggingEnabled": True,
        "post": {"enabled": True},
        "ssh": {"enabled": True, "allowSelectedIp": ["10.0.0.1"]},
        "localUi": {"enabled": True, "allowSelectedIp": [], "portNumber": 8080},
        "console": {"enabled": True},
        "snmp": {"enabled": True, "allowSelectedIp": []},
        "icmp": {"enabled": True, "allowSelectedIp": [], "allowSelectedIpV6": []},
    },
    "networkProtectionSettings": PROTECTION,
    "networkProtectionSettingsV6": PROTECTION,
    "statefulFirewallSettings": FLOWS,
    "statefulFirewallSettingsV6": FLOWS,
    "securityFeatures": FEATURES,
    "etm": {
        "etmSecurityProfile": "p",
        "etmSecurityProfileName": "p",
        "description": "d",
        "enabled": True,
        "securityFeatures": FEATURES,
    },
}


def _default(key: str) -> dict[str, Json]:
    found = cast("dict[str, Json]", module_template_value("firewall", key))
    return {k: v for k, v in found.items() if k not in DEAD}


def _edge(stated: Json) -> dict[str, Json]:
    written = target(FIREWALL, stated, {}, ctx=Context(EDGE, profile=PROFILE))
    assert is_dict(written)
    return written


@pytest.mark.parametrize("key", SECTIONS)
def test_an_empty_firewall_section_is_the_edges_own_at_its_default(key: str) -> None:
    assert _edge({key: {}})[key] == _default(key)


def test_a_partial_firewall_section_takes_the_rest_from_its_default() -> None:
    ssh: Json = {"enabled": True, "allowSelectedIp": ["10.0.0.9"]}
    assert _edge({"services": {"ssh": ssh}})["services"] == {
        **_default("services"),
        "ssh": ssh,
    }


def test_a_firewall_root_value_equal_to_the_profiles_is_the_edges_own() -> None:
    assert (
        _edge({"stateful_firewall_enabled": True})["stateful_firewall_enabled"] is True
    )


def test_v4_and_v6_settings_are_taken_over_apart() -> None:
    written = _edge({"statefulFirewallSettings": {}})
    assert written["statefulFirewallSettings"] == _default("statefulFirewallSettings")
    assert "statefulFirewallSettingsV6" not in written
    assert "stateful_firewall_enabled" not in written


def test_a_network_protection_section_is_taken_over_alone() -> None:
    written = _edge({"networkProtectionSettingsV6": {}})
    assert "networkProtectionSettings" not in written


def test_a_security_features_section_leaves_atp_inherited() -> None:
    written = _edge({"securityFeatures": {}})
    assert "atp_enabled" not in written


@pytest.mark.parametrize("key", SECTIONS)
def test_null_returns_a_firewall_section_to_the_profile(key: str) -> None:
    owned = _edge({key: {}})
    written = target(FIREWALL, {key: None}, owned, ctx=Context(EDGE, profile=PROFILE))
    assert is_dict(written)
    assert key not in written
