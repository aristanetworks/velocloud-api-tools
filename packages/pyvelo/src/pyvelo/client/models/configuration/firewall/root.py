"""The ``firewall`` module's data.

``profile_false_wins`` is how the VCO combines ``firewall_enabled`` across layers.
"""

from typing import Annotated

from pydantic import Field

from pyvelo.client.models.configuration.common import (
    find_segment,
)
from pyvelo.client.models.configuration.profile_segments import template_default
from pyvelo.core import (
    Alias,
    Authority,
    Default,
    Inheritable,
    Layered,
    Unconverted,
    kind_default,
)
from pyvelo.core.fields import DefaultingScalar, KeyField
from pyvelo.core.layers import L
from pyvelo.engine.annotations import Layering, Member, Presence, RefersTo

from .rules import FirewallInboundRule, FirewallInboundRuleV6
from .security_features import (
    EtmSettings,
    NetworkProtectionSettings,
    SecurityFeatureSettings,
)
from .segment import FirewallSegment
from .services import FirewallServices
from .stateful import StatefulFirewallSettings


def profile_false_wins(profile_value: object) -> bool:
    """The VCO's rule for ``firewall_enabled``.

    A profile that has it off turns it off for every edge.
    """
    return profile_value is False


class FirewallData(Layered[L]):
    """The firewall module's data.

    The module-level values are ``Inheritable``: the edge may store its own, in
    three groups whose members change ownership together (``stateful``,
    ``network_protection`` and ``atp``). Each has a display default, read from
    the packaged profile template, for a layer that stores nothing. The IPv4 and
    IPv6 inbound rule lists are declared at the module root.
    """

    firewall_enabled: Annotated[
        Inheritable[bool],
        Alias("firewall_enabled"),
        Layering("inheritable", Presence(null_inherits=True)),
        Default(True),
        Authority(profile_false_wins),
    ] = Field(default=...)
    inbound: Annotated[
        Unconverted[list[FirewallInboundRule]],
        KeyField("name", alt="rule_logical_id", renames=True),
    ] = kind_default(factory=list)
    inbound_v6: Annotated[
        Unconverted[list[FirewallInboundRuleV6]],
        Alias("inboundV6"),
        KeyField("name", alt="rule_logical_id", renames=True),
    ] = kind_default(factory=list)
    segments: Annotated[
        list[FirewallSegment[L]],
        KeyField("segment.name", alt="segment.segment_id", lasting=True),
        RefersTo(
            "segment_name", at="segment.name", if_loaded=True, refused_if_stated=True
        ),
    ] = Field(default_factory=list)
    syslog_forwarding: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=False)]],
        Alias("syslog_forwarding"),
        Layering("inheritable", Presence(null_inherits=True)),
        Default(False),
    ] = Field(default=...)

    firewall_logging_enabled: Annotated[
        Inheritable[
            Annotated[bool | None, DefaultingScalar(bool | None, default=None)]
        ],
        Alias("firewall_logging_enabled"),
        Layering("inheritable", Presence(null_inherits=True)),
        Default(False),
    ] = Field(default=...)
    atp_enabled: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=False)]],
        Alias("atp_enabled"),
        Layering("inheritable", Presence(null_inherits=True)),
        Member("atp", anchor=True),
        Default(False),
    ] = Field(default=...)
    stateful_firewall_enabled: Annotated[
        Inheritable[Annotated[bool, DefaultingScalar(bool, default=True)]],
        Alias("stateful_firewall_enabled"),
        Layering("inheritable", Presence(null_inherits=True)),
        Member("stateful"),
        Default(False),
    ] = Field(default=...)

    security_features: Annotated[
        Inheritable[SecurityFeatureSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Member("atp"),
        Default(
            factory=template_default(
                SecurityFeatureSettings, "firewall", "securityFeatures"
            )
        ),
    ] = Field(default=...)

    etm: Annotated[
        Inheritable[EtmSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Default(factory=template_default(EtmSettings, "firewall", "etm")),
    ] = Field(default=...)

    services: Annotated[
        Inheritable[FirewallServices],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Default(factory=template_default(FirewallServices, "firewall", "services")),
    ] = Field(default=...)

    network_protection_settings: Annotated[
        Inheritable[NetworkProtectionSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Member("network_protection", anchor=True),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettings"
            )
        ),
    ] = Field(default=...)
    network_protection_settings_v6: Annotated[
        Inheritable[NetworkProtectionSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Member("network_protection"),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettingsV6"
            )
        ),
    ] = Field(default=...)

    stateful_firewall_settings: Annotated[
        Inheritable[StatefulFirewallSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Member("stateful", anchor=True),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettings"
            )
        ),
    ] = Field(default=...)
    stateful_firewall_settings_v6: Annotated[
        Inheritable[StatefulFirewallSettings],
        Layering("inheritable", Presence(null_inherits=True, profile_base=True)),
        Member("stateful"),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettingsV6"
            )
        ),
    ] = Field(default=...)

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> FirewallSegment[L]:
        return find_segment(self.segments, name=name, segment_id=segment_id)
