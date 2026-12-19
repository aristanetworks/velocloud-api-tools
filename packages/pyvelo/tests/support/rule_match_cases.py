import dataclasses
from ipaddress import IPv4Network
from typing import Final, Literal

from put_context import desired_at
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.model import ServiceGroup
from pyvelo.config.model.common import PortRange
from pyvelo.config.model.policy import BusinessPolicyRule, PolicyAction, PolicyMatch
from pyvelo.config.model.rule_match import GroupRef
from pyvelo.core.json import Json

AG: Final = "a1b2c3d4-0000-4000-8000-00000000a001"
SG: Final = "a1b2c3d4-0000-4000-8000-00000000b001"
CORP: Final[dict[str, Json]] = {"address_group": "corp-users"}
WEB: Final[dict[str, Json]] = {"service_group": "web"}
HIGH_PORTS: Final[dict[str, Json]] = {"low": 1024, "high": 2048}
SOURCE_24: Final = {"sip": "10.62.1.0", "ssm": "255.255.255.0"}
BOTH: Final = "a side matches by groups or by address and ports, not both"
GROUP: Final = "ut1-dc-servers"
WEB_ROW: Final[dict[str, Json]] = {
    "id": 9101, "logicalId": SG, "name": "web", "object": "PROPERTY",
    "type": "port_group", "data": [{"proto": 6, "port_low": 443, "port_high": 443}],
}  # fmt: skip
DC_SERVERS: Final = GroupRef(address_group=GROUP)
WEB_GROUP: Final = GroupRef(service_group="web")
NET_62: Final = IPv4Network("10.62.1.0/24")
NET_61: Final = IPv4Network("10.61.0.0/16")
HIGH_RANGE: Final = PortRange(low=1024, high=2048)
WEB_SERVICES: Final = ServiceGroup(
    kind="ServiceGroup", name="web", tcp=(443,), udp=(53,)
)


def rule(match: PolicyMatch, name: str = "r1") -> BusinessPolicyRule:
    return BusinessPolicyRule(
        name=name, match=match, action=PolicyAction(priority="low")
    )


def key_sets(row: dict[str, Json]) -> tuple[set[str], set[str]]:
    return set(as_object(row["match"])), set(as_object(row["action"]))


def ports(side: Literal["s", "d"], low: int, high: int) -> dict[str, Json]:
    return {f"{side}port_low": low, f"{side}port_high": high}


def context(stage: str) -> Desired:
    ctx = desired_at(stage)
    names = dataclasses.replace(ctx.names, service_groups={SG: "web"})
    return dataclasses.replace(ctx, service_groups={"web": WEB_ROW}, names=names)
