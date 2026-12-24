from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import applied_writes, u1_applied
from fake_vco import UPDATE
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from pyvelo.manage.model.common import PortRange
from pyvelo.manage.model.policy import PolicyMatch
from rule_match_cases import DC_SERVERS, NET_62, WEB_GROUP, WEB_SERVICES, rule
from schedule_documents import WEB_GROUP_KEY, retiring, with_spoke_rules

FIRST: Final = (
    rule(PolicyMatch(source=DC_SERVERS, destination=WEB_GROUP), "dc-web"),
    rule(
        PolicyMatch(
            source=NET_62,
            protocol="tcp",
            destination_ports=PortRange(low=9000, high=9100),
            ip_version="ipv4",
        ),
        "lab-backups",
    ),
    rule(PolicyMatch(protocol="gre"), "tunnels"),
    rule(PolicyMatch(protocol="icmp", ip_version="ipv4"), "pings"),
    rule(PolicyMatch(application="Box"), "box"),
)
CHANGED: Final = (
    rule(PolicyMatch(source=WEB_GROUP, destination=DC_SERVERS), "dc-web"),
    rule(
        PolicyMatch(
            source=IPv4Network("10.62.2.0/24"),
            protocol="udp",
            source_ports=1024,
            destination_ports=53,
            ip_version="ipv4",
        ),
        "lab-backups",
    ),
    rule(PolicyMatch(protocol="gre", application="Box"), "tunnels"),
    rule(PolicyMatch(destination=DC_SERVERS), "pings"),
)
WITHOUT_WEB: Final = (rule(PolicyMatch(source=DC_SERVERS), "dc-web"), *CHANGED[1:])


async def test_policy_rules_on_every_match_field_are_added_changed_and_removed(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)

    added = await applied_writes(
        fake, with_spoke_rules(WEB_SERVICES, business_policy=FIRST), root
    )
    assert added == [INSERT_GROUP, UPDATE]

    changed = await applied_writes(
        fake, with_spoke_rules(WEB_SERVICES, business_policy=CHANGED), root
    )
    assert changed == [UPDATE]

    dropped = await applied_writes(
        fake,
        retiring(with_spoke_rules(business_policy=WITHOUT_WEB), WEB_GROUP_KEY),
        root,
    )
    assert dropped == [UPDATE, DELETE_GROUP]

    removed = await applied_writes(fake, with_spoke_rules(business_policy=()), root)
    assert removed == [UPDATE]
