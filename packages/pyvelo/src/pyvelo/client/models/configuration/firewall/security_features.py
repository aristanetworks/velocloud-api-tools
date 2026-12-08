"""The firewall's network protection settings: TCP, ICMP and IP based attack checks."""

from typing import TYPE_CHECKING, Annotated, cast

from pydantic import Field

from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.core import VcoModel
from pyvelo.engine import annotations as rules

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

_TEMPLATE = cast(
    "dict[str, Json]", module_template_value("firewall", "networkProtectionSettings")
)


class TcpBasedAttacks(VcoModel):
    invalid_flags: bool = False
    enable_land: bool = False
    enable_syn_fragment: bool = False


class IcmpBasedAttacks(VcoModel):
    enable_ping_of_death: bool = True
    enable_fragment: bool = False


class IpBasedAttacks(VcoModel):
    enable_unknown_protocol: bool = False
    enable_insecure_options: bool = False


class NetworkProtectionSettings(VcoModel):
    denylist_duration: int = 10
    new_connection_threshold: int = 25
    denylist: bool = False
    detection_time: int = 10

    tcp_based_attacks_enabled: bool = False
    tcp_based_attacks: Annotated[
        TcpBasedAttacks, rules.Default(_TEMPLATE["tcpBasedAttacks"])
    ] = Field(default_factory=TcpBasedAttacks)

    icmp_based_attacks_enabled: bool = False
    icmp_based_attacks: Annotated[
        IcmpBasedAttacks, rules.Default(_TEMPLATE["icmpBasedAttacks"])
    ] = Field(default_factory=IcmpBasedAttacks)

    ip_based_attacks_enabled: bool = False
    ip_based_attacks: Annotated[
        IpBasedAttacks, rules.Default(_TEMPLATE["ipBasedAttacks"])
    ] = Field(default_factory=IpBasedAttacks)

    tcp_half_open_threshold_enabled: bool = False


class SecurityFeatureSettings(VcoModel):
    idps_enabled: bool = False
    url_filtering_enabled: bool = False
    malicious_ip_filtering_enabled: bool = False


class EtmSettings(VcoModel):
    etm_security_profile: str = ""
    etm_security_profile_name: str = ""
    description: str = ""
    enabled: bool = False
    security_features: SecurityFeatureSettings = Field(
        default_factory=SecurityFeatureSettings
    )
