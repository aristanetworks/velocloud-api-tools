from dataclasses import replace
from ipaddress import IPv4Network
from pathlib import Path
from typing import Final

from execute_helpers import converged, run, sent_since, u1_applied
from fake_vco import UPDATE, FakeVco
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from pyvelo.config.load import Documents
from pyvelo.config.model import ServiceGroup
from pyvelo.config.model.common import GLOBAL_SEGMENT, PortRange
from pyvelo.config.model.profile import FirewallMatch, FirewallRule, GroupRef
from pyvelo.config.model.service_group import IcmpMatch
from schedule_documents import DOCS
from schedule_helpers import SPOKE

WEB: Final = ServiceGroup(kind="ServiceGroup", name="web", tcp=(443,), udp=(53,))
PING: Final = ServiceGroup(kind="ServiceGroup", name="ping", icmp=(IcmpMatch(type=8),))
DC: Final = GroupRef(address_group="ut1-dc-servers")
WEB_REF: Final = GroupRef(service_group="web")
PING_REF: Final = GroupRef(service_group="ping")


def deny(name: str, match: FirewallMatch) -> FirewallRule:
    return FirewallRule(name=name, match=match, action="deny")


FIRST: Final = (
    deny("dc-web", FirewallMatch(source=DC, destination=WEB_REF)),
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
    deny("dc-web", FirewallMatch(source=PING_REF, destination=WEB_REF)),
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
    deny("pings", FirewallMatch(destination=DC)),
)
WITHOUT_WEB: Final = (
    deny("dc-web", FirewallMatch(source=PING_REF)),
    *CHANGED[1:],
)


def with_firewall(rules: tuple[FirewallRule, ...], *groups: ServiceGroup) -> Documents:
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"firewall": rules})
    profile = spoke.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})
    return replace(
        DOCS,
        profiles={**DOCS.profiles, SPOKE.name: profile},
        service_groups={group.name: group for group in groups},
    )


async def applied(fake: FakeVco, docs: Documents, root: Path) -> list[str]:
    since = len(fake.calls)
    report = await run(fake, docs, root)
    assert report.ok, report
    assert await converged(fake, docs, root)
    return [method for method, _ in sent_since(fake, since)]


async def test_firewall_rules_on_every_match_field_are_added_changed_and_removed(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)

    added = await applied(fake, with_firewall(FIRST, WEB), root)
    assert added == [INSERT_GROUP, UPDATE]

    changed = await applied(fake, with_firewall(CHANGED, WEB, PING), root)
    assert changed == [INSERT_GROUP, UPDATE]

    dropped = await applied(fake, with_firewall(WITHOUT_WEB, PING), root)
    assert dropped == [UPDATE, DELETE_GROUP]

    removed = await applied(fake, with_firewall((), PING), root)
    assert removed == [UPDATE]
