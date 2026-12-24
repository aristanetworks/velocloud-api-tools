import copy
import re
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import (
    configuration_named,
    device_settings_row,
    run,
    u1_applied,
    writes,
)
from fake_vco import UPDATE
from fake_vco_seed import Row
from pyvelo.manage.draft import edit as draft_edit
from pyvelo.manage.observe import Listing
from pyvelo.manage.snapshot import Snapshot
from schedule_edits import SPOKE_FILE
from schedule_helpers import copy_hub_and_spokes, edit, load

SERVICE: Final = "zscaler-arista-demo"


@pytest.mark.parametrize(
    ("old", "new", "told"),
    [
        (
            "application: Salesforce",
            "application: Salesforse",
            ".match.application: no application named 'Salesforse'; there is: Box,",
        ),
        (
            "application: Salesforce",
            "category: Nothing",
            ".match.category: no application category named 'Nothing'",
        ),
        (
            SERVICE,
            "Nowhere",
            f"no cloud security service named 'Nowhere'; there is: {SERVICE}",
        ),
    ],
)
async def test_a_name_of_nothing_is_refused_before_any_write(
    tmp_path: Path, old: str, new: str, told: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, old, new)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert told in report.refused
    assert writes(fake, since) == []


async def test_a_service_without_automated_deployment_is_refused_before_any_write(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    objects = fake.store.objects
    manual: Row = copy.deepcopy(
        next(row for row in objects.values() if row["name"] == SERVICE)
    )
    manual["name"] = "manual"
    manual["data"]["config"]["automateDeployment"] = False
    objects[max(objects) + 1] = manual
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, SERVICE, "manual")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "is not set for automated deployment; there is: " in report.refused
    assert writes(fake, since) == []


async def test_a_draft_refuses_an_unknown_application_at_plan(tmp_path: Path) -> None:
    fake, _ = await u1_applied(tmp_path)
    since = len(fake.calls)
    async with draft_edit(fake.client()) as draft:
        rules = (await draft.profile("ut1-spoke")).firewall
        _ = rules.add_first("a", action="deny", application="Salesforse")
        (why,) = (await draft.plan()).refused
    assert why.startswith(
        'profile ut1-spoke: firewall["a"].application:'
        " no application named 'Salesforse'; there is: "
    )
    assert writes(fake, since) == []


def _branch_to_branch(entry: Row) -> None:
    entry["vpn"] |= {"enabled": False, "edgeToEdge": True}


def _gre(entry: Row) -> None:
    entry["css"]["enabled"] = False
    entry["css"]["config"] = {"tunnelingProtocol": "GRE"}


VPN: Final = (
    "    vpn:\n      hubs: [ut1-hub-1]\n      backhaul: [ut1-hub-1]\n"
    "      conditional_backhaul: true\n"
)
SECURITY: Final = (
    f"    cloud_security:\n      service: {SERVICE}\n      deployment: automated\n"
)


@pytest.mark.parametrize(
    ("block", "dormant", "told"),
    [
        (VPN, _branch_to_branch, r"\.vpn: turning it on would .*edgeToEdge"),
        (SECURITY, _gre, r"\.cloud_security: turning it on would .*security config"),
    ],
    ids=["vpn", "cloud security"],
)
async def test_turning_on_over_dormant_settings_no_file_can_state_is_refused(
    tmp_path: Path, block: str, dormant: Callable[[Row], None], told: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, block, "")
    assert (await run(fake, load(files), state)).ok
    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    dormant(settings["data"]["segments"][0])
    edit(files, SPOKE_FILE, "    firewall:\n", f"{block}    firewall:\n")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert re.search(told, report.refused)
    assert writes(fake, since) == []


async def test_a_shared_application_name_is_refused_when_only_its_rule_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, state = await u1_applied(tmp_path)
    listed = Listing.snapshot

    def with_two(*args: Any) -> Snapshot:
        found = listed(*args)
        named = {**found.applications, 999999: "Salesforce"}
        return replace(found, applications=named)

    monkeypatch.setattr(Listing, "snapshot", with_two)
    files = copy_hub_and_spokes(tmp_path)
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused is None
    edit(files, SPOKE_FILE, "          priority: high\n", "          priority: low\n")
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "'Salesforce' names more than one application" in report.refused
    assert writes(fake, since) == []


async def test_dormant_settings_refuse_nothing_that_is_not_written(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, VPN, "")
    assert (await run(fake, load(files), state)).ok
    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    entry = settings["data"]["segments"][0]
    _branch_to_branch(entry)
    entry["css"]["config"]["tunnelingProtocol"] = "GRE"
    edit(files, SPOKE_FILE, "    firewall:\n", f"{VPN}    firewall:\n")
    edit(files, SPOKE_FILE, "          priority: high\n", "          priority: low\n")
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused is None
    assert writes(fake, since) == [UPDATE]


async def test_a_draft_opens_a_partly_read_profile_with_a_rule_named_as_a_number(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    rule = (
        "      - name: '10'\n        match: {}\n"
        "        action: {priority: normal, scope: internet,"
        " backhaul_hubs: [ut1-hub-1], routes: {internet: backhaul}}\n"
    )
    head = "    business_policy:\n"
    edit(files, SPOKE_FILE, head, f"{head}{rule}")
    assert (await run(fake, load(files), state)).ok
    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    settings["data"]["segments"][0]["vpn"]["edgeToEdge"] = True
    async with draft_edit(fake.client()) as draft:
        assert (await draft.profile("ut1-spoke")).firewall.names() != ()


async def test_a_service_turned_off_outside_the_run_does_not_block_other_changes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    _gre(settings["data"]["segments"][0])
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "          priority: high\n", "          priority: low\n")
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused is None
    assert writes(fake, since) == [UPDATE]


async def test_a_switch_of_service_is_refused_only_when_the_files_ask_for_it(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    objects = fake.store.objects
    second = copy.deepcopy(next(r for r in objects.values() if r["name"] == SERVICE))
    second |= {"id": 9001, "name": "second", "logicalId": "service-9001"}
    objects[9001] = second
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, SERVICE, "second")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert f"does not change {SERVICE} to another service in one step" in report.refused
    assert writes(fake, since) == []

    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    settings["data"]["segments"][0]["css"]["provider"]["logicalId"] = "service-9001"
    row = settings["refs"]["deviceSettings:css:provider"]
    row |= {"name": "second", "logicalId": "service-9001"}
    edit(files, SPOKE_FILE, "second", SERVICE)
    edit(files, SPOKE_FILE, "          priority: high\n", "          priority: low\n")
    assert (await run(fake, load(files), state)).refused is None
    assert writes(fake, since) == [UPDATE]
