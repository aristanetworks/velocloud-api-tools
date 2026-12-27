"""The ``firewall`` module's data, and the local form of its inheritable groups.

``profile_false_wins`` is how the VCO combines ``firewall_enabled`` across layers.
"""

from typing import Annotated, ClassVar

from pydantic import Field

from pyvelo.client.models.configuration.common import (
    find_segment,
)
from pyvelo.client.models.configuration.template_defaults import template_default
from pyvelo.core import (
    Alias,
    Authority,
    ByPresence,
    Default,
    Inheritable,
    Layered,
    MemberOf,
    Unconverted,
    VcoModel,
    kind_default,
)
from pyvelo.core.field_kind import L
from pyvelo.core.fields import DefaultingScalar, KeyField
from pyvelo.core.layers import OwnedGroup

from .rules import FirewallInboundRule, FirewallInboundRuleV6
from .security_features import NetworkProtectionSettings, SecurityFeatureSettings
from .segment import FirewallSegment
from .services import FirewallServices
from .stateful import StatefulFirewallSettings


def profile_false_wins(profile_value: object) -> bool:
    """The VCO's rule for ``firewall_enabled``.

    A profile that has it off turns it off for every edge.
    """
    return profile_value is False


class StatefulLocal(VcoModel):
    """What the group ``stateful`` stores when it is local.

    Every member, all required.
    """

    stateful_firewall_settings: StatefulFirewallSettings
    stateful_firewall_settings_v6: StatefulFirewallSettings
    stateful_firewall_enabled: bool


class NetworkProtectionLocal(VcoModel):
    """What the group ``network_protection`` stores when it is local.

    Every member, all required.
    """

    network_protection_settings: NetworkProtectionSettings
    network_protection_settings_v6: NetworkProtectionSettings


class AtpLocal(VcoModel):
    """What the group ``atp`` stores when it is local: every member, all required."""

    atp_enabled: bool
    security_features: SecurityFeatureSettings


class FirewallData(Layered[L]):
    """The firewall module's data.

    The module-level values are ``Inheritable``: the edge may store its own, in
    three groups whose members change ownership together (``stateful``,
    ``network_protection`` and ``atp``). Each has a display default, read from
    the packaged profile template, for a layer that stores nothing. ``inbound``
    and ``inbound_v6`` are not declared yet.
    """

    firewall_enabled: Annotated[
        Inheritable[bool],
        Alias("firewall_enabled"),
        ByPresence(),
        Default(True),
        Authority(profile_false_wins),
    ] = Field(default=...)
    inbound: Annotated[
        Unconverted[list[FirewallInboundRule]],
        KeyField("name", alt="rule_logical_id"),
    ] = kind_default(factory=list)
    inbound_v6: Annotated[
        Unconverted[list[FirewallInboundRuleV6]],
        Alias("inboundV6"),
        KeyField("name", alt="rule_logical_id"),
    ] = kind_default(factory=list)
    segments: Annotated[
        list[FirewallSegment[L]], KeyField("segment.name", alt="segment.segment_id")
    ] = Field(default_factory=list)
    syslog_forwarding: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=False)]],
        Alias("syslog_forwarding"),
        ByPresence(),
        Default(False),
    ] = Field(default=...)

    firewall_logging_enabled: Annotated[
        Inheritable[
            Annotated[bool | None, DefaultingScalar(bool | None, default=None)]
        ],
        Alias("firewall_logging_enabled"),
        ByPresence(),
        Default(False),
    ] = Field(default=...)
    atp_enabled: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=False)]],
        Alias("atp_enabled"),
        ByPresence(),
        MemberOf("atp"),
        Default(False),
    ] = Field(default=...)
    stateful_firewall_enabled: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=True)]],
        Alias("stateful_firewall_enabled"),
        ByPresence(),
        MemberOf("stateful"),
        Default(False),
    ] = Field(default=...)

    security_features: Annotated[
        Inheritable[SecurityFeatureSettings],
        ByPresence(),
        MemberOf("atp"),
        Default(
            factory=template_default(
                SecurityFeatureSettings, "firewall", "securityFeatures"
            )
        ),
    ] = Field(default=...)

    services: Annotated[
        Inheritable[FirewallServices],
        ByPresence(),
        Default(factory=template_default(FirewallServices, "firewall", "services")),
    ] = Field(default=...)

    network_protection_settings: Annotated[
        Inheritable[NetworkProtectionSettings],
        ByPresence(),
        MemberOf("network_protection"),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettings"
            )
        ),
    ] = Field(default=...)
    network_protection_settings_v6: Annotated[
        Inheritable[NetworkProtectionSettings],
        ByPresence(),
        MemberOf("network_protection"),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettingsV6"
            )
        ),
    ] = Field(default=...)

    stateful_firewall_settings: Annotated[
        Inheritable[StatefulFirewallSettings],
        ByPresence(),
        MemberOf("stateful"),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettings"
            )
        ),
    ] = Field(default=...)
    stateful_firewall_settings_v6: Annotated[
        Inheritable[StatefulFirewallSettings],
        ByPresence(),
        MemberOf("stateful"),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettingsV6"
            )
        ),
    ] = Field(default=...)

    stateful: ClassVar[OwnedGroup] = OwnedGroup(
        "stateful", anchor="stateful_firewall_settings", bundle=StatefulLocal
    )
    network_protection: ClassVar[OwnedGroup] = OwnedGroup(
        "network_protection",
        anchor="network_protection_settings",
        bundle=NetworkProtectionLocal,
    )
    atp: ClassVar[OwnedGroup] = OwnedGroup("atp", anchor="atp_enabled", bundle=AtpLocal)

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> FirewallSegment[L]:
        return find_segment(self.segments, name=name, segment_id=segment_id)
