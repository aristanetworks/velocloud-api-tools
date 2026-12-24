from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import applied_writes, u1_applied
from fake_vco import UPDATE
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from pyvelo.manage.model import ServiceGroup
from pyvelo.manage.model.common import PortRange
from pyvelo.manage.model.profile import FirewallMatch, FirewallRule, GroupRef
from pyvelo.manage.model.service_group import IcmpMatch
from rule_match_cases import DC_SERVERS, WEB_GROUP, WEB_SERVICES
from schedule_documents import WEB_GROUP_KEY, retiring, with_spoke_rules

PING: Final = ServiceGroup(kind="ServiceGroup", name="ping", icmp=(IcmpMatch(type=8),))
PING_REF: Final = GroupRef(service_group="ping")


def deny(name: str, match: FirewallMatch) -> FirewallRule:
    return FirewallRule(name=name, match=match, action="deny")


FIRST: Final = (
    deny("dc-web", FirewallMatch(source=DC_SERVERS, destination=WEB_GROUP)),
    deny(
        "lab-ssh",
        FirewallMatch(
            source=IPv4Network("10.62.1.0/24"),
            destination=IPv4Network("10.61.0.0/16"),
            protocol="tcp",
            destination_ports=PortRange(low=8000, high=8100),
        ),
    ),
    deny("tunnels", FirewallMatch(protocol="gre")),
    deny("pings", FirewallMatch(protocol="icmp")),
    deny("no-salesforce", FirewallMatch(application="Salesforce")),
)
CHANGED: Final = (
    deny("dc-web", FirewallMatch(source=PING_REF, destination=WEB_GROUP)),
    deny(
        "lab-ssh",
        FirewallMatch(
            source=IPv4Network("10.62.2.0/24"),
            protocol="udp",
            source_ports=1024,
            destination_ports=53,
        ),
    ),
    deny("tunnels", FirewallMatch(protocol="gre", application="Salesforce")),
    deny("pings", FirewallMatch(destination=DC_SERVERS)),
)
WITHOUT_WEB: Final = (
    deny("dc-web", FirewallMatch(source=PING_REF)),
    *CHANGED[1:],
)


async def test_firewall_rules_on_every_match_field_are_added_changed_and_removed(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)

    added = await applied_writes(
        fake, with_spoke_rules(WEB_SERVICES, firewall=FIRST), root
    )
    assert added == [INSERT_GROUP, UPDATE]

    changed = await applied_writes(
        fake, with_spoke_rules(WEB_SERVICES, PING, firewall=CHANGED), root
    )
    assert changed == [INSERT_GROUP, UPDATE]

    dropped = await applied_writes(
        fake,
        retiring(with_spoke_rules(PING, firewall=WITHOUT_WEB), WEB_GROUP_KEY),
        root,
    )
    assert dropped == [UPDATE, DELETE_GROUP]

    removed = await applied_writes(fake, with_spoke_rules(PING, firewall=()), root)
    assert removed == [UPDATE]
