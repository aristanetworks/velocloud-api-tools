from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import applied_writes, u1_applied
from fake_vco import UPDATE
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from pyvelo.config.model import ServiceGroup
from pyvelo.config.model.common import PortRange
from pyvelo.config.model.policy import BusinessPolicyRule, PolicyAction, PolicyMatch
from pyvelo.config.model.rule_match import GroupRef
from schedule_documents import with_spoke_rules

WEB: Final = ServiceGroup(kind="ServiceGroup", name="web", tcp=(443,), udp=(53,))
DC: Final = GroupRef(address_group="ut1-dc-servers")
WEB_REF: Final = GroupRef(service_group="web")
LAB: Final = IPv4Network("10.62.1.0/24")


def low(name: str, match: PolicyMatch) -> BusinessPolicyRule:
    return BusinessPolicyRule(
        name=name, match=match, action=PolicyAction(priority="low")
    )


FIRST: Final = (
    low("dc-web", PolicyMatch(source=DC, destination=WEB_REF)),
    low(
        "lab-backups",
        PolicyMatch(
            source=LAB,
            protocol="tcp",
            destination_ports=PortRange(low=9000, high=9100),
            ip_version="ipv4",
        ),
    ),
    low("tunnels", PolicyMatch(protocol="gre")),
    low("pings", PolicyMatch(protocol="icmp", ip_version="ipv4")),
    low("box", PolicyMatch(application="Box")),
)
CHANGED: Final = (
    low("dc-web", PolicyMatch(source=WEB_REF, destination=DC)),
    low(
        "lab-backups",
        PolicyMatch(
            source=IPv4Network("10.62.2.0/24"),
            protocol="udp",
            source_ports=1024,
            destination_ports=53,
            ip_version="ipv4",
        ),
    ),
    low("tunnels", PolicyMatch(protocol="gre", application="Box")),
    low("pings", PolicyMatch(destination=DC)),
)
WITHOUT_WEB: Final = (low("dc-web", PolicyMatch(source=DC)), *CHANGED[1:])


async def test_policy_rules_on_every_match_field_are_added_changed_and_removed(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)

    added = await applied_writes(
        fake, with_spoke_rules(WEB, business_policy=FIRST), root
    )
    assert added == [INSERT_GROUP, UPDATE]

    changed = await applied_writes(
        fake, with_spoke_rules(WEB, business_policy=CHANGED), root
    )
    assert changed == [UPDATE]

    dropped = await applied_writes(
        fake, with_spoke_rules(business_policy=WITHOUT_WEB), root
    )
    assert dropped == [UPDATE, DELETE_GROUP]

    removed = await applied_writes(fake, with_spoke_rules(business_policy=()), root)
    assert removed == [UPDATE]
