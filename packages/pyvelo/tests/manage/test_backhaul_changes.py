from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    run,
    u1_applied,
    writes,
)
from fake_vco import DISABLE_BACKHAUL, ENABLE_BACKHAUL, UPDATE, held
from pyvelo.manage.problems import DocumentError
from schedule_edits import SPOKE_FILE
from schedule_helpers import copy_hub_and_spokes, edit, load

VPN: Final = (
    "      hubs: [ut1-hub-1]\n      backhaul: [ut1-hub-1]\n"
    "      conditional_backhaul: true\n"
)
HUB_ONLY: Final = "      hubs: [ut1-hub-1]\n"
RULE: Final = "    business_policy:\n"
BACKHAULED: Final = (
    f"{RULE}      - name: web\n        match: {{}}\n"
    "        action: {priority: normal, scope: internet, backhaul_hubs: [ut1-hub-1],"
    " routes: {internet: backhaul}}\n"
)


async def test_a_hub_loses_and_regains_the_backhaul_role_while_listed(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    for old, new, call in (
        (VPN, HUB_ONLY, DISABLE_BACKHAUL),
        (HUB_ONLY, VPN, ENABLE_BACKHAUL),
    ):
        edit(files, SPOKE_FILE, old, new)
        since = len(fake.calls)
        assert (await run(fake, load(files), state)).ok
        assert writes(fake, since) == [call, UPDATE]
        assert await converged(fake, load(files), state)


async def test_a_hub_is_dropped_together_with_the_rule_that_uses_it(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, RULE, BACKHAULED)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, BACKHAULED, RULE)
    edit(files, SPOKE_FILE, f"    vpn:\n{VPN}", "    vpn: {}\n")
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert writes(fake, since) == [UPDATE, UPDATE]
    assert await converged(fake, load(files), state)


async def test_swapping_a_hub_a_rule_uses_in_one_run_is_refused_with_the_way(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, RULE, BACKHAULED)
    assert (await run(fake, load(files), state)).ok
    text = (files / SPOKE_FILE).read_text()
    _ = (files / SPOKE_FILE).write_text(text.replace("ut1-hub-1", "ut1-spoke-2"))
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "ut1-hub-1 is not a VPN hub of the segment" in report.refused
    assert "keep the old one too, apply, then drop it" in report.refused
    assert writes(fake, since) == []


@pytest.mark.parametrize(
    ("vpn", "told"),
    [
        (
            "      hubs: [ut1-hub-1, ut1-hub-1]\n",
            "listed more than once: ut1-hub-1; list each once",
        ),
        (
            "      conditional_backhaul: true\n",
            "conditional backhaul needs a VPN hub to fall back to",
        ),
    ],
)
def test_a_vpn_the_vco_cannot_use_is_refused(
    tmp_path: Path, vpn: str, told: str
) -> None:
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, VPN, vpn)
    with pytest.raises(DocumentError, match=told):
        _ = load(files)


async def test_a_hub_swap_is_refused_beside_a_rule_that_cannot_be_read(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, RULE, BACKHAULED)
    assert (await run(fake, load(files), state)).ok
    text = (files / SPOKE_FILE).read_text()
    _ = (files / SPOKE_FILE).write_text(text.replace("ut1-hub-1", "ut1-spoke-2"))
    spoke = configuration_named(fake, "ut1-spoke")
    firewall = held(fake, spoke, "firewall")["data"]["segments"][0]
    firewall["outbound"][0]["action"]["unknownSetting"] = True
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "ut1-hub-1 is not a VPN hub of the segment" in report.refused
    assert writes(fake, since) == []


async def test_a_run_that_stops_after_the_role_call_says_what_is_left(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, VPN, HUB_ONLY)
    stopped = await run(fake, load(files), state, limit=1)
    assert not stopped.ok
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert writes(fake, since) == []
    (stuck,) = report.stuck
    assert "vpn" in stuck.fields[0]


@pytest.mark.parametrize("unread", ["another rule", "a default rule"])
async def test_a_hub_is_kept_while_the_rule_that_uses_it_cannot_be_written(
    tmp_path: Path, unread: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, RULE, BACKHAULED)
    assert (await run(fake, load(files), state)).ok
    policy = held(fake, configuration_named(fake, "ut1-spoke"), "QOS")
    entry = policy["data"]["segments"][0]
    rows = entry["defaults" if unread == "a default rule" else "rules"]
    (row, *_) = (row for row in rows if row["name"] != "web")
    row["action"]["unknownSetting"] = True
    edit(files, SPOKE_FILE, BACKHAULED, RULE)
    edit(files, SPOKE_FILE, f"    vpn:\n{VPN}", "    vpn: {}\n")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert 'rule "web" still uses ut1-hub-1 and cannot be changed' in report.refused
    assert writes(fake, since) == []


async def test_an_edit_made_during_a_role_call_is_not_overwritten(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "      backhaul: [ut1-hub-1]\n", "")
    settings = device_settings_row(fake, configuration_named(fake, "ut1-spoke"))

    def turn_off(params: object, result: object) -> None:
        del params, result
        vpn = settings["data"]["segments"][0]["vpn"]
        vpn["conditionalBackhaul"] = False

    fake.after[DISABLE_BACKHAUL] = turn_off
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert "changed outside the run" in report.executed.stop.reason
    assert writes(fake, since) == [DISABLE_BACKHAUL]


async def test_a_hub_kept_without_backhaul_loses_the_role_as_the_vpn_comes_back_on(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, f"    vpn:\n{VPN}", "")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, "    firewall:\n", f"    vpn:\n{HUB_ONLY}    firewall:\n")
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert writes(fake, since) == [DISABLE_BACKHAUL, UPDATE]
    assert await converged(fake, load(files), state)
