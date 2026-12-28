from pathlib import Path
from typing import Final

from execute_helpers import (
    configuration_named,
    device_settings_row,
    make_vlan_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fill_helpers import row_named
from manage_segment_helpers import unreadable_default_rule
from pyvelo.manage.draft import edit as draft_edit
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.run_report import RunReport
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE, copy_hub_and_spokes, edit, load
from vlan_override_helpers import spoke_profile_family

GE3: Final = ("models", "edge6X0", "interfaces", "GE3")
RULE: Final = ("segments", GLOBAL_SEGMENT, "business_policy", "critical-app")


def assert_held(report: RunReport, path: FieldPath) -> None:
    assert report.refused is None
    assert report.schedule is not None
    assert (SPOKE, path) in {
        (hold.resource, hold.change.path) for hold in report.schedule.held
    }


async def with_unreadable_vlan(tmp_path: Path) -> tuple[FakeVco, Path]:
    fake, state = await u1_applied(tmp_path)
    make_vlan_unreadable(
        device_settings_row(fake, configuration_named(fake, SPOKE.name))
    )
    return fake, state


async def test_a_held_port_change_that_would_delete_subinterfaces_is_not_refused(
    tmp_path: Path,
) -> None:
    fake, state = await with_unreadable_vlan(tmp_path)
    port = row_named(spoke_profile_family(fake, state)["routedInterfaces"], "GE3")
    port["subinterfaces"] = [
        {"subinterfaceId": 100, "subinterfaceType": "SUB_INTERFACE"}
    ]
    files = copy_hub_and_spokes(tmp_path)
    routed = "GE3: {mode: routed, role: wan, addressing: dhcp}"
    edit(files, SPOKE_FILE, routed, "GE3: {mode: access, vlan: corp}")
    since = len(fake.calls)
    assert_held(await run(fake, load(files), state), GE3)
    assert writes(fake, since) == []


async def test_a_held_rule_that_names_an_unknown_application_is_not_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    policy = held(fake, configuration_named(fake, SPOKE.name), "QOS")
    unreadable_default_rule(policy["data"]["segments"][0])
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "application: Salesforce", "application: Salesforse")
    since = len(fake.calls)
    assert_held(await run(fake, load(files), state), RULE)
    assert writes(fake, since) == []


async def test_a_draft_with_held_device_settings_refuses_an_unknown_application(
    tmp_path: Path,
) -> None:
    fake, _ = await with_unreadable_vlan(tmp_path)
    since = len(fake.calls)
    async with draft_edit(fake.client()) as draft:
        rules = (await draft.profile(SPOKE.name)).firewall
        _ = rules.add_first("a", action="deny", application="Salesforse")
        (why,) = (await draft.plan()).refused
    assert "no application named 'Salesforse'" in why
    assert writes(fake, since) == []
