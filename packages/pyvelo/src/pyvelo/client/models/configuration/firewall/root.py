"""The ``firewall`` module's data, and the local form of its inheritable groups.

``profile_false_wins`` is how the VCO combines ``firewall_enabled`` across layers.
"""

from typing import Annotated, Any

from pydantic import Field, PrivateAttr

from pyvelo.client.models.configuration.common import (
    copy_profile_segments,
    find_segment,
    get_or_create_segment,
    profile_segment_id,
    profile_segment_name,
)
from pyvelo.client.models.configuration.profile_segments import template_default
from pyvelo.core import (
    Alias,
    Authority,
    Default,
    Inheritable,
    Layered,
    Unconverted,
    VcoModel,
    kind_default,
)
from pyvelo.core.fields import DefaultingScalar, KeyField
from pyvelo.core.layers import L
from pyvelo.engine.annotations import Layering, Member, Presence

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
        Layering("inheritable", Presence(null_inherits=True)),
        Member("atp"),
        Default(
            factory=template_default(
                SecurityFeatureSettings, "firewall", "securityFeatures"
            )
        ),
    ] = Field(default=...)

    services: Annotated[
        Inheritable[FirewallServices],
        Layering("inheritable", Presence(null_inherits=True)),
        Default(factory=template_default(FirewallServices, "firewall", "services")),
    ] = Field(default=...)

    network_protection_settings: Annotated[
        Inheritable[NetworkProtectionSettings],
        Layering("inheritable", Presence(null_inherits=True)),
        Member("network_protection", anchor=True),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettings"
            )
        ),
    ] = Field(default=...)
    network_protection_settings_v6: Annotated[
        Inheritable[NetworkProtectionSettings],
        Layering("inheritable", Presence(null_inherits=True)),
        Member("network_protection"),
        Default(
            factory=template_default(
                NetworkProtectionSettings, "firewall", "networkProtectionSettingsV6"
            )
        ),
    ] = Field(default=...)

    stateful_firewall_settings: Annotated[
        Inheritable[StatefulFirewallSettings],
        Layering("inheritable", Presence(null_inherits=True)),
        Member("stateful", anchor=True),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettings"
            )
        ),
    ] = Field(default=...)
    stateful_firewall_settings_v6: Annotated[
        Inheritable[StatefulFirewallSettings],
        Layering("inheritable", Presence(null_inherits=True)),
        Member("stateful"),
        Default(
            factory=template_default(
                StatefulFirewallSettings, "firewall", "statefulFirewallSettingsV6"
            )
        ),
    ] = Field(default=...)

    _profile_segments: list[dict[str, Any]] | None = PrivateAttr(default=None)

    def bind_profile(self, profile_data: object) -> None:
        """Remember the profile module this layer inherits from.

        *profile_data* is that module's raw ``data`` (anything else, as for an
        edge whose profile has no firewall module, is a profile with no
        segments). Its segments are what :meth:`segment` copies a missing
        segment's descriptor from.
        """
        self._profile_segments = copy_profile_segments(profile_data)

    def segment(self, name: str) -> FirewallSegment[L]:
        """The segment called *name*; a layer that lacks it gets an empty entry.

        The new entry has the profile segment's descriptor and inherits all of
        its content. Raises ``UnboundError`` if the data is not
        bound to a profile (see :meth:`bind_profile`) and ``ValueError`` if the
        profile has no such segment. Use :meth:`get_segment` to look up without
        creating.
        """
        # FirewallSegment[layer], where the layer is this data's own.
        segment_class: Any = FirewallSegment
        segment_type: type[FirewallSegment[L]] = segment_class[self.layer()]
        return get_or_create_segment(
            self.segments,
            name,
            self._profile_segments,
            "firewall",
            segment_type.model_validate,
            self.config_context,
        )

    def profile_segment_name(self, selector: object) -> str | None:
        """The bound profile's name for the segment *selector* names, or None.

        See :func:`~pyvelo.client.models.configuration.common.profile_segment_name`.
        Raises ``UnboundError`` if the data is not bound to a profile.
        """
        return profile_segment_name(self._profile_segments, selector)

    def profile_segment_id(self, selector: object) -> object | None:
        """The ``segmentId`` of the bound profile's segment *selector* names, or None.

        See :func:`~pyvelo.client.models.configuration.common.profile_segment_id`.
        Raises ``UnboundError`` if the data is not bound to a profile.
        """
        return profile_segment_id(self._profile_segments, selector)

    def get_segment(
        self, *, name: str | None = None, segment_id: int | None = None
    ) -> FirewallSegment[L]:
        return find_segment(self.segments, name=name, segment_id=segment_id)
