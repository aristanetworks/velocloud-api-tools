"""What the firewall's layers read from the rows a VCO stores."""

import copy
import uuid
from typing import Any

import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.firewall import (
    FirewallOutboundRule,
    OutboundRuleMatch,
    StatefulFirewallSettings,
    StatefulLocal,
)
from pyvelo.client.models.configuration.qos import QosRuleMatch
from pyvelo.client.schemas.configuration import FirewallConfigurationModule
from pyvelo.core import Edge, Profile
from pyvelo.core.effective import effective_view
from pyvelo.core.errors import GroupOwnershipError
from pyvelo.core.field_kind import Effective
from pyvelo.core.resolved import Origin

from .write_helpers import fw

PROFILE_STATEFUL: dict[str, Any] = {
    "statefulFirewallSettings": {"udpFlowTimeout": 600},
    "statefulFirewallSettingsV6": {"udpFlowTimeout": 700},
    "stateful_firewall_enabled": False,
}


def desc(sid: int, name: str) -> dict[str, object]:
    return {
        "segmentId": sid,
        "name": name,
        "type": "REGULAR",
        "segmentLogicalId": f"00000000-0000-0000-0000-{sid:012d}",
    }


def modules(
    edge_raw: dict[str, Any], profile_raw: dict[str, Any] | None = None
) -> tuple[FirewallConfigurationModule[Edge], FirewallConfigurationModule[Profile]]:
    """An edge module of *edge_raw*, and a profile module of *profile_raw*."""
    edge = fw({"segments": [], **edge_raw}, layer=Edge)
    profile = fw({"segments": [], **(profile_raw or {})}, layer=Profile, module_id=2)
    return edge, profile


def test_an_explicit_false_is_local() -> None:
    edge, _ = modules({"syslog_forwarding": False})
    owned = edge.data.syslog_forwarding
    assert (owned.is_local, owned.local) == (True, False)


def test_a_stored_null_is_kept_and_does_not_count_as_local() -> None:
    edge, profile = modules({"syslog_forwarding": None})
    owned = edge.data.syslog_forwarding
    assert owned.stored is None
    assert owned.is_local is False
    assert owned.local is MISSING
    # The profile stores nothing for it either: the effective value is the display
    # default.
    view = effective_view(edge.data, profile.data, FirewallData[Effective])
    assert view.syslog_forwarding.origin is Origin.FACTORY
    stores = effective_view(
        edge.data,
        modules({}, {"syslog_forwarding": True})[1].data,
        FirewallData[Effective],
    )
    assert (stores.syslog_forwarding.origin, stores.syslog_forwarding.value) == (
        Origin.PROFILE,
        True,
    )
    assert edge.raw_data == {"segments": [], "syslog_forwarding": None}


def test_setting_one_stateful_member_while_inherited_refuses() -> None:
    edge, _ = modules({}, PROFILE_STATEFUL)
    with pytest.raises(GroupOwnershipError):
        edge.data.stateful_firewall_enabled.set_local(False)
    # The group, made local first, is the profile's values.
    edge.data.stateful.set_local(
        StatefulLocal(
            stateful_firewall_settings=StatefulFirewallSettings(udp_flow_timeout=5),
            stateful_firewall_settings_v6=StatefulFirewallSettings(),
            stateful_firewall_enabled=False,
        )
    )
    local = edge.data.stateful_firewall_settings.local
    assert isinstance(local, StatefulFirewallSettings)
    assert local.udp_flow_timeout == 5


def test_a_rule_match_keeps_the_vco_s_vlan_type_key_for_key() -> None:
    stored = {"vlan_type": "local", "svlan": 3}
    match = OutboundRuleMatch.model_validate(stored)
    assert match.vlan_type == "local"
    written = match.model_dump(mode="json", by_alias=True, exclude_unset=True)
    assert written == stored


def test_a_rule_keeps_its_logging_flags_key_for_key() -> None:
    base = {"name": "r", "action": {"allow_or_deny": "deny"}, "match": {}}
    flagged = {**base, "hostedLoggingEnabled": True, "syslogForwardingEnabled": False}
    for stored in (flagged, base):
        written = FirewallOutboundRule.model_validate(stored).model_dump(
            mode="json", by_alias=True, exclude_unset=True
        )
        assert written == stored
    loaded = FirewallOutboundRule.model_validate(flagged)
    assert loaded.hosted_logging_enabled is True
    assert loaded.syslog_forwarding_enabled is False
    assert FirewallOutboundRule.model_validate(base).hosted_logging_enabled is MISSING


# --- an outbound rule's object groups ------------------------------------------

GROUP = "00000000-0000-0000-0000-0000000000a9"
GROUP_RULE: dict[str, Any] = {
    "name": "by-group",
    "ruleLogicalId": "00000000-0000-0000-0000-000000000051",
    # As the UI stores a rule that names one group: the other three are null.
    "match": {
        "sAddressGroup": GROUP,
        "sPortGroup": None,
        "dAddressGroup": None,
        "dPortGroup": None,
    },
    "action": {"allow_or_deny": "allow"},
}


def group_rules() -> dict[str, Any]:
    segment = {"segment": desc(0, "Global Segment"), "outbound": [GROUP_RULE]}
    return copy.deepcopy({"segments": [segment]})


def test_an_edge_rule_whose_groups_are_stored_null_loads() -> None:
    raw = group_rules()
    module = fw(raw, layer=Edge)
    match = module.data.segments[0].outbound[0].match
    assert match.source_address_group == uuid.UUID(GROUP)
    assert match.source_port_group is None
    assert match.destination_address_group is None
    assert match.destination_port_group is None
    assert module.raw_data == raw


def test_a_qos_rule_still_refuses_a_null_group() -> None:
    # No VCO was seen to store one there.
    with pytest.raises(ValidationError, match="sAddressGroup"):
        _ = QosRuleMatch.model_validate({"sAddressGroup": None})
