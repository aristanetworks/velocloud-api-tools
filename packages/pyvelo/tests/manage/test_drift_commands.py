import asyncio
import shutil
from pathlib import Path
from typing import Final

import pytest
from draft_helpers import module, stored_object
from execute_helpers import (
    GROUP_FILE,
    GROUP_X,
    U1,
    edit_group,
    fail_read_after,
    group_folder,
    record_all,
    rename_group,
    shorten_guest_lease,
    store_text,
    writes,
)
from fake_vco import ENABLE_BACKHAUL, UPDATE, FakeVco
from hub_role_ways import own_backhaul_rule
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage.__main__ import main
from pyvelo.manage.state_files import opened_store
from schedule_edits import SPOKE_FILE
from schedule_helpers import GROUP, HUB_AND_SPOKES, SPOKE, copy_hub_and_spokes, edit
from state_helpers import AFTER_FIRST_SAVE, needs_permissions, stopped_before, stored

PLANNED: Final = (
    "create AddressGroup ut1-dc-servers\n"
    '  + kind = "AddressGroup"\n'
    '  + name = "ut1-dc-servers"\n'
    '  + prefixes["10.99.0.0/16"] = true\n'
    "  + version = 1\n"
)
REPORTED: Final = (
    "build\n  1. create AddressGroup ut1-dc-servers\n"
    "changed\n  AddressGroup ut1-dc-servers\n    + created\n"
)


def test_drift_prints_each_outside_change_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    assert capsys.readouterr().out == PLANNED + REPORTED
    assert stored(state).applied == "c1"
    assert main(["drift", *common], client=fake.client()) == 0
    assert capsys.readouterr().out == ""
    every = ["rollback", *common, "--all", "--commit", "c3"]
    assert main(every, client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: nothing drifted or conflicts; nothing to rollback\n"
    )
    asyncio.run(edit_group(fake))
    before = store_text(state)
    assert main(["drift", *common], client=fake.client()) == 5
    assert capsys.readouterr().out == (
        f"{GROUP_FILE} name: renamed outside the run to elsewhere, was"
        " ut1-dc-servers\n"
        f'{GROUP_FILE} prefixes["10.7.0.0/16"]: last applied and files'
        " absent, VCO true\n"
        f'{GROUP_FILE} prefixes["10.99.0.0/16"]: last applied and files'
        " true, VCO absent\n"
    )
    assert store_text(state) == before


def test_drift_says_which_object_stops_being_managed_and_writes_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    asyncio.run(edit_group(fake))
    (folder / GROUP_FILE).unlink()
    with (folder / "target.yaml").open("a") as file:
        _ = file.write(f"stop_managing:\n  address_groups: [{GROUP.name}]\n")
    before, sent = store_text(state), writes(fake)
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 0
    assert capsys.readouterr().out == (
        "AddressGroup ut1-dc-servers: listed under stop_managing; the next apply stops"
        " managing it and sends nothing for it\n"
    )
    assert store_text(state) == before
    assert writes(fake) == sent


def test_drift_prints_a_conflict_with_its_refusal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), tmp_path / "docs", tmp_path / "state"
    _ = shutil.copytree(HUB_AND_SPOKES, folder)
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    _ = capsys.readouterr()
    made = stored(state).ids[SPOKE]
    shorten_guest_lease(fake, made)
    spoke = folder / "profiles" / "ut1-spoke.yaml"
    _ = spoke.write_text(spoke.read_text().replace("lease: 4h", "lease: 12h"))
    before = store_text(state)
    assert main(["drift", *common], client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: Profile ut1-spoke vlans.guest.dhcp: last applied, files and"
        " VCO all differ\n"
        "profiles/ut1-spoke.yaml vlans.guest.dhcp (device settings): last applied"
        ' {"lease":"4h","mode":"server","options":[]},'
        ' files {"lease":"12h","mode":"server","options":[]},'
        ' VCO {"lease":"1h","mode":"server","options":[]}\n'
        + "".join(
            f"edges/ut1-spoke-{n}.yaml vlans (device settings): cannot be read: VLAN 20"
            " 'guest': the row differs from the profile's; the next profile write will"
            " rewrite it\n"
            for n in (1, 2)
        )
    )
    assert store_text(state) == before
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 3
    assert stored(state).applied == "c1"


def test_apply_names_the_defaults_in_its_steps_when_asked_but_not_in_its_stop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder = FakeVco(SPOKE_EDGES_STAGE), tmp_path / "docs"
    state = tmp_path / "state"
    _ = shutil.copytree(HUB_AND_SPOKES, folder)
    with opened_store(state, "lab") as store:
        asyncio.run(record_all(fake, U1, store))
    spoke = folder / "profiles" / "ut1-spoke.yaml"
    _ = spoke.write_text(spoke.read_text().replace("lease: 4h", "lease: 12h"))
    fake.fail_next(UPDATE)
    common = [str(folder), "--state", str(state), "--commit", "c1", "--show-defaults"]
    assert main(["apply", *common], client=fake.client()) == 5
    lines = capsys.readouterr().out.splitlines()
    write = "write Profile ut1-spoke device settings (also adds"
    (step,) = (line for line in lines if line.startswith(f"  1. {write} "))
    (stop,) = (line for line in lines if line.startswith("stopped at step 1 "))
    assert "models.routedInterfaces.trusted, " in step
    assert stop.startswith(f"stopped at step 1 ({write} 20 defaults, as a save")


def test_rollback_writes_the_files_back_over_the_vco_changes_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    asyncio.run(edit_group(fake))
    _ = capsys.readouterr()
    nothing = ["rollback", *common, "address-group", "ut1-dc-servers", "dns"]
    assert main([*nothing, "--commit", "c2"], client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: AddressGroup ut1-dc-servers dns: no drift or conflict to rollback\n"
    )
    back = ["rollback", *common, GROUP_FILE, "--commit", "c2"]
    assert main(back, client=fake.client()) == 0
    assert capsys.readouterr().out == (
        "update AddressGroup ut1-dc-servers\n"
        '  + name = "ut1-dc-servers"\n'
        '  - prefixes["10.7.0.0/16"] (was true)\n'
        '  + prefixes["10.99.0.0/16"] = true\n'
        "build\n"
        "  1. rename AddressGroup elsewhere to ut1-dc-servers\n"
        "  2. update AddressGroup ut1-dc-servers prefixes\n"
        "changed\n"
        "  AddressGroup ut1-dc-servers\n"
        "    ~ name: elsewhere -> ut1-dc-servers\n"
        "    - prefixes: 10.7.0.0/16\n"
        "    + prefixes: 10.99.0.0/16\n"
    )
    assert main(["drift", *common], client=fake.client()) == 0
    assert capsys.readouterr().out == ""
    every = ["rollback", *common, "--all", "--commit", "c3"]
    assert main(every, client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: nothing drifted or conflicts; nothing to rollback\n"
    )


def test_adopt_writes_the_vco_changes_named_into_the_files_and_sends_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    asyncio.run(edit_group(fake, "ut1-dc-servers"))
    _ = capsys.readouterr()
    sent, before = len(writes(fake)), store_text(state)
    assert main(["adopt", *common, "--all"], client=fake.client()) == 0
    assert store_text(state) == before
    assert capsys.readouterr().out == (
        f'adopted {GROUP_FILE}: prefixes["10.7.0.0/16"], prefixes["10.99.0.0/16"]\n'
    )
    assert (folder / GROUP_FILE).read_text() == (
        "kind: AddressGroup\nname: ut1-dc-servers\nprefixes: [10.7.0.0/16]\n"
    )
    assert len(writes(fake)) == sent
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 0
    assert len(writes(fake)) == sent
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 0
    assert capsys.readouterr().out == ""
    asyncio.run(edit_group(fake))
    sent = len(writes(fake))
    assert main(["adopt", *common, "--all"], client=fake.client()) == 0
    moved = GROUP_FILE.replace("ut1-dc-servers", "elsewhere")
    assert capsys.readouterr().out == (
        f"moved {GROUP_FILE} to {moved}\nadopted {moved}: name, renamed_from\n"
    )
    assert main(["apply", *common, "--commit", "c3"], client=fake.client()) == 0
    assert len(writes(fake)) == sent


def test_drift_and_adopt_work_while_a_run_holds_the_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    asyncio.run(edit_group(fake, "ut1-dc-servers"))
    _ = capsys.readouterr()
    with opened_store(state, "lab"):
        assert main(["drift", *common], client=fake.client()) == 5
        assert f"{GROUP_FILE} prefixes" in capsys.readouterr().out
        assert main(["adopt", *common, "--all"], client=fake.client()) == 0
    assert capsys.readouterr().out.startswith(f"adopted {GROUP_FILE}: ")


def test_a_failed_save_is_explained(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    command = ["apply", str(group_folder(tmp_path)), "--state", str(state)]
    with stopped_before(AFTER_FIRST_SAVE, OSError("disk full")):
        assert main([*command, "--commit", "c1"], client=fake.client()) == 5
    out, err = capsys.readouterr()
    assert out == PLANNED + (
        "the state could not be saved: disk full\n"
        "what was sent before that is in the VCO; run the command again to continue\n"
    )
    assert err == ""
    assert stored(state).pending == {GROUP}
    assert main([*command, "--commit", "c1"], client=fake.client()) == 0


type Verb = tuple[str, ...]
COMMANDS: Final[tuple[Verb, ...]] = (
    ("apply", "--commit", "c1"),
    ("drift",),
    ("rollback", "--all", "--commit", "c1"),
    ("adopt", "--all"),
)


def state_command(root: Path, verb: Verb) -> list[str]:
    name, *options = verb
    return [name, str(root / "docs"), "--state", str(root / "state"), *options]


@pytest.mark.parametrize("verb", COMMANDS, ids=lambda verb: verb[0])
def test_a_malformed_state_file_refuses_the_command_and_sends_nothing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: Verb
) -> None:
    fake, state = FakeVco(), tmp_path / "state/lab"
    _ = group_folder(tmp_path)
    state.mkdir(parents=True)
    (state / "ids.yaml").write_text("Widget x: 5\n")
    assert main(state_command(tmp_path, verb), client=fake.client()) == 3
    assert capsys.readouterr() == (
        "refused: lab/ids.yaml:1: unknown kind 'Widget'\n",
        "",
    )
    assert fake.calls == []


@needs_permissions
@pytest.mark.parametrize("verb", COMMANDS, ids=lambda verb: verb[0])
def test_a_state_file_that_cannot_be_read_refuses_the_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: Verb
) -> None:
    fake, state = FakeVco(), tmp_path / "state/lab"
    _ = group_folder(tmp_path)
    state.mkdir(parents=True)
    (state / "ids.yaml").touch(0o000)
    assert main(state_command(tmp_path, verb), client=fake.client()) == 3
    assert capsys.readouterr() == ("refused: lab/ids.yaml: Permission denied\n", "")
    assert fake.calls == []


@pytest.mark.parametrize("verb", COMMANDS, ids=lambda verb: verb[0])
def test_a_file_where_the_state_folder_should_be_refuses_the_command(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: Verb
) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    _ = group_folder(tmp_path)
    state.mkdir()
    (state / "lab").touch()
    assert main(state_command(tmp_path, verb), client=fake.client()) == 3
    assert capsys.readouterr() == ("refused: lab: Not a directory\n", "")
    assert fake.calls == []


def test_drift_lists_what_it_cannot_read_next_to_what_changed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    asyncio.run(edit_group(fake, GROUP.name))
    row = module(fake, SPOKE.name, "firewall")
    row["data"]["segments"][0]["outbound"][0]["action"]["unknownSetting"] = True
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 5
    *changed, unread = capsys.readouterr().out.splitlines()
    assert [line.split(":")[0] for line in changed] == [
        f'{GROUP_FILE} prefixes["10.7.0.0/16"]',
        f'{GROUP_FILE} prefixes["10.99.0.0/16"]',
    ]
    assert unread.startswith(f'{SPOKE_FILE} segments["Global Segment"].firewall')
    assert " (firewall): cannot be read: " in unread
    assert "unknownSetting" in unread


def test_drift_does_not_list_what_it_cannot_read_of_an_object_no_longer_managed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    stored_object(fake, GROUP.name)["data"][0]["unknownSetting"] = True
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 4
    assert "unknownSetting" in capsys.readouterr().out
    (folder / GROUP_FILE).unlink()
    with (folder / "target.yaml").open("a") as file:
        _ = file.write(f"stop_managing:\n  address_groups: [{GROUP.name}]\n")
    assert main(["drift", *common], client=fake.client()) == 0
    assert "unknownSetting" not in capsys.readouterr().out


def test_a_drift_that_a_rename_refuses_lists_what_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    stored_object(fake, GROUP.name)["data"][0]["unknownSetting"] = True
    renamed = f"name: {GROUP_X.name}\nrenamed_from: {GROUP.name}"
    edit(folder, GROUP_FILE, f"name: {GROUP.name}", renamed)
    file = GROUP_FILE.replace(GROUP.name, GROUP_X.name)
    _ = (folder / GROUP_FILE).rename(folder / file)
    asyncio.run(rename_group(fake, "other"))
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 3
    told = capsys.readouterr().out.splitlines()
    assert "renamed to 'other' in the VCO" in told[0]
    assert told[-1].startswith(f"{file} ")
    assert "cannot be read: " in told[-1]
    assert "unknownSetting" in told[-1]


def test_a_drift_that_a_hub_in_use_refuses_lists_what_it_cannot_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    own_backhaul_rule(fake, "ut1-spoke-1")
    row = module(fake, SPOKE.name, "firewall")
    row["data"]["segments"][0]["outbound"][0]["action"]["unknownSetting"] = True
    edit(folder, SPOKE_FILE, "      backhaul: [ut1-hub-1]\n", "")
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 3
    told = capsys.readouterr().out
    assert "is still used by edge ut1-spoke-1's own business policy rule" in told
    assert (
        f'{SPOKE_FILE} segments["Global Segment"].firewall (firewall): cannot' in told
    )


def test_drift_names_a_hub_whose_role_differs_from_the_backhaul_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    (hub,) = (r for r in fake.store.objects.values() if r["type"] == "edgeHub")
    hub["data"]["roles"]["backHaulEdge"] = False
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 5
    assert capsys.readouterr().out == (
        'profiles/ut1-spoke.yaml segments["Global Segment"].vpn (device settings): the'
        " role of ut1-hub-1 differs from the list; the next apply sends: enable"
        " backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)\n"
    )
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 0
    assert main(["drift", *common], client=fake.client()) == 0


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("conditional_backhaul: true", "conditional_backhaul: false"),
        ("lease: 4h", "lease: 12h"),
    ],
    ids=["another VPN setting", "a VLAN"],
)
def test_drift_names_a_role_that_differs_while_another_setting_changes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], old: str, new: str
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    (hub,) = (r for r in fake.store.objects.values() if r["type"] == "edgeHub")
    hub["data"]["roles"]["backHaulEdge"] = False
    edit(folder, SPOKE_FILE, old, new)
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 5
    assert "the role of ut1-hub-1 differs from the list" in capsys.readouterr().out


def test_drift_names_a_leftover_role_that_the_next_settings_write_takes_away(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    edit(
        folder,
        SPOKE_FILE,
        "backhaul: [ut1-hub-1]",
        "backhaul: [ut1-hub-1, ut1-spoke-2]",
    )
    edit(folder, SPOKE_FILE, "hubs: [ut1-hub-1]", "hubs: [ut1-hub-1, ut1-spoke-2]")
    fail_read_after(fake, ENABLE_BACKHAUL, 1)
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) != 0
    edit(folder, SPOKE_FILE, ", ut1-spoke-2]\n      backhaul", "]\n      backhaul")
    edit(
        folder,
        SPOKE_FILE,
        "backhaul: [ut1-hub-1, ut1-spoke-2]",
        "backhaul: [ut1-hub-1]",
    )
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    _ = capsys.readouterr()
    assert main(["drift", *common], client=fake.client()) == 5
    assert "the role of ut1-spoke-2 differs from the list\n" in capsys.readouterr().out
