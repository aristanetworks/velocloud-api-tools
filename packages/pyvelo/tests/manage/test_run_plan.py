import asyncio
import io
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Final

import pytest
from draft_helpers import delete_group, stored_object
from execute_helpers import (
    GROUP_FILE,
    edit_group,
    group_applied,
    group_folder,
    ids_of,
    leave_group,
    make_cloud_security_unreadable,
    u1_applied,
    with_group,
    writes,
)
from fake_vco import FakeVco
from fake_vco_groups import INSERT_GROUP
from high_availability_helpers import ON_GE2, make_ge2_access
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.__main__ import main
from pyvelo.manage.load import Documents
from pyvelo.manage.plan_run import BeforeWrites, Planned
from pyvelo.manage.run import apply, roll_back
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import Named
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from schedule_documents import GROUP_ONLY, leaving
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import (
    GROUP,
    HUB_AND_SPOKES,
    SPOKE,
    copy_hub_and_spokes,
    edit,
)
from state_helpers import contents

REFUSAL: Final = "refused: the token may not do this"
CHANGED: Final = with_group(GROUP_ONLY, GROUP.name, None)
BLOCKS_X: Final = """\
          destination: {address_group: ut1-dc-servers}
        action: deny
"""
CREATES_THE_GROUP: Final = "create AddressGroup ut1-dc-servers\n"


def add_prefix(folder: Path) -> None:
    edit(folder, GROUP_FILE, "prefixes: [", "prefixes: [10.98.0.0/16, ")


def test_plan_with_state_sends_only_reads_and_leaves_the_state_folder_alone(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    command = ["plan", str(folder), "--state", str(state)]
    assert main(command, client=fake.client(read_only=True)) == 0
    assert capsys.readouterr().out.startswith(CREATES_THE_GROUP)
    assert fake.calls != []
    assert writes(fake) == []
    assert not state.exists()
    applied = ["apply", *command[1:], "--commit", "c1"]
    assert main(applied, client=fake.client()) == 0
    leave_group(folder)
    before, sent = contents(state), writes(fake)
    _ = capsys.readouterr()
    assert main(command, client=fake.client(read_only=True)) == 0
    assert "listed under stop_managing" in capsys.readouterr().out
    assert contents(state) == before
    assert writes(fake) == sent


def test_apply_starts_with_what_plan_with_state_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]

    def printed(*command: str) -> str:
        _ = main([command[0], *common, *command[1:]], client=fake.client())
        return capsys.readouterr().out

    def applied_as_planned(commit: str) -> str:
        planned = printed("plan")
        assert planned != ""
        applied = printed("apply", "--commit", commit)
        assert applied.startswith(planned)
        assert applied != planned
        return planned

    assert CREATES_THE_GROUP in applied_as_planned("c1")
    asyncio.run(edit_group(fake, GROUP.name))
    make_ge2_access(folder)
    with (folder / "edges/ut1-spoke-2.yaml").open("a") as file:
        _ = file.write(ON_GE2)
    planned = applied_as_planned("c2")
    assert f'{GROUP_FILE} prefixes["10.7.0.0/16"]: last applied' in planned
    assert "Edge ut1-spoke-2: an apply sets high availability" in planned
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    delete_group(fake, GROUP.name)
    refused = printed("plan")
    assert GROUP.label in refused
    assert "update Profile" not in refused
    assert printed("apply", "--commit", "c3").startswith(refused)


def test_the_plan_is_on_standard_output_before_the_first_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, folder, written = FakeVco(), group_folder(tmp_path), io.BytesIO()
    at_first_write: list[bytes] = []
    fake.edit_before_next(
        INSERT_GROUP, lambda: at_first_write.append(written.getvalue())
    )
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(written, encoding="utf-8"))
    command = ["apply", str(folder), "--state", str(tmp_path / "state")]
    assert main([*command, "--commit", "c1"], client=fake.client()) == 0
    (shown,) = at_first_write
    assert shown.decode().startswith(CREATES_THE_GROUP)


def nothing(_fake: FakeVco, _folder: Path) -> None:
    pass


def change_files(_fake: FakeVco, folder: Path) -> None:
    add_prefix(folder)


def delete_in_vco(fake: FakeVco, _folder: Path) -> None:
    delete_group(fake, GROUP.name)


def make_unreadable(fake: FakeVco, _folder: Path) -> None:
    stored_object(fake, GROUP.name)["data"][0]["unknownSetting"] = True


def change_in_vco(fake: FakeVco, _folder: Path) -> None:
    asyncio.run(edit_group(fake, GROUP.name))


@pytest.mark.parametrize(
    ("case", "status", "told"),
    [
        (nothing, 0, ""),
        (change_files, 0, '+ prefixes["10.98.0.0/16"] = true'),
        (delete_in_vco, 3, GROUP.label),
        (make_unreadable, 4, "cannot be read: "),
        (change_in_vco, 5, "last applied and files"),
    ],
    ids=["nothing to do", "a change", "refused", "unreadable", "changed outside"],
)
def test_plan_with_state_ends_like_drift(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    case: Callable[[FakeVco, Path], None],
    status: int,
    told: str,
) -> None:
    fake, folder, state = FakeVco(), group_folder(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    case(fake, folder)
    assert main(["drift", *common], client=fake.client()) == status
    _ = capsys.readouterr()
    assert main(["plan", *common], client=fake.client()) == status
    out = capsys.readouterr().out
    assert told in out
    assert (out == "") is (told == "")


async def test_a_change_the_run_holds_back_is_planned_as_held_with_its_reason(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, *SPOKE_EDGE_FILES)
    edit(folder, SPOKE_EDGE_FILES[1], "10.2.10.1/24", "10.2.11.1/24")
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    command = ["plan", str(folder), "--state", str(state)]
    assert await asyncio.to_thread(main, command, fake.client()) == 4
    unreadable = "cloud security: no service with logicalId None"
    security = 'segments["Global Segment"].cloud_security'
    why = f"held with {security}: {unreadable} (held)"
    kept = f"kept while Profile ut1-spoke keeps VLAN guest, whose removal is {why}"
    fields = (
        "addressing",
        "advertise",
        "dhcp",
        "dns_proxy",
        "ping_response",
        "segment",
        "vlan_id",
    )
    assert capsys.readouterr().out.splitlines() == [
        "update Profile ut1-spoke",
        f"  ? models.edge6X0.interfaces.GE2: {why}",
        f"  ? {security}: {unreadable} (held)",
        *(f"  ? vlans.guest.{field}: {why}" for field in fields),
        "update Edge ut1-spoke-1",
        f"  ? vlans.guest.address: {kept}",
        f"  ? vlans.guest.fixed: {kept}",
        "update Edge ut1-spoke-2",
        '  + vlans.corp.address = "10.2.11.1/24"',
        f"  ? vlans.guest.address: {kept}",
        f"  ? vlans.guest.fixed: {kept}",
        f"{SPOKE_FILE} {security} (device settings): cannot be read: {unreadable}",
    ]


def test_plan_with_state_refuses_a_comment_whose_author_is_not_found_as_apply_does(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, state = FakeVco(), copy_hub_and_spokes(tmp_path), tmp_path / "state"
    common = [str(folder), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    edit(folder, SPOKE_FILE, BLOCKS_X, f"{BLOCKS_X}        comments: [a]\n")
    _ = capsys.readouterr()
    printed: list[str] = []
    for command in (["plan", *common], ["apply", *common, "--commit", "c2"]):
        fake.fail_next("enterprise/getApiTokens")
        assert main(command, client=fake.client()) == 3
        printed.append(capsys.readouterr().out)
    planned, applied = printed
    assert planned.startswith("the author of the comments the run adds is not found: ")
    assert applied == planned
    tokens_read = fake.count("enterprise/getApiTokens")
    assert main(["drift", *common], client=fake.client()) == 0
    assert fake.count("enterprise/getApiTokens") == tokens_read


type Run = Callable[
    [Documents, VcoClientProtocol, Store, BeforeWrites], Awaitable[RunReport]
]


async def applying(
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    before_writes: BeforeWrites,
) -> RunReport:
    return await apply(
        documents, client, store, commit="c2", before_writes=before_writes
    )


async def rolling_back(
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    before_writes: BeforeWrites,
) -> RunReport:
    return await roll_back(
        documents,
        client,
        store,
        (Named(GROUP),),
        commit="c2",
        before_writes=before_writes,
    )


@pytest.mark.parametrize("run", [applying, rolling_back])
async def test_a_refusal_before_the_writes_sends_none(tmp_path: Path, run: Run) -> None:
    fake, _ = await group_applied(tmp_path)
    await edit_group(fake, GROUP.name)
    sent, before = writes(fake), contents(tmp_path)
    given: list[Planned] = []

    def refuse(planned: Planned) -> str:
        given.append(planned)
        return REFUSAL

    with opened_store(tmp_path, "lab") as store:
        report = await run(CHANGED, fake.client(), store, refuse)
    assert report.refused == REFUSAL
    assert not report.ok
    assert [planned.plan for planned in given] == [report.plan]
    assert writes(fake) == sent
    assert contents(tmp_path) == before
    with opened_store(tmp_path, "lab") as store:
        _ = await run(CHANGED, fake.client(), store, lambda _: None)
    assert len(writes(fake)) > len(sent)


async def test_a_refusal_before_the_writes_forgets_no_object(tmp_path: Path) -> None:
    fake, made = await group_applied(tmp_path)
    docs = leaving(GROUP_ONLY, GROUP)
    with opened_store(tmp_path, "lab") as store:
        report = await applying(docs, fake.client(), store, lambda _: REFUSAL)
    assert report.refused == REFUSAL
    assert ids_of(tmp_path) == {GROUP: made}
    with opened_store(tmp_path, "lab") as store:
        assert (await applying(docs, fake.client(), store, lambda _: None)).ok
    assert ids_of(tmp_path) == {}


async def test_a_run_refused_by_its_plan_is_not_shown_before_the_writes() -> None:
    fake, given = FakeVco(enterprise=None), list[Planned]()
    report = await applying(GROUP_ONLY, fake.client(), Store(), given.append)
    assert report.refused is not None
    assert given == []


def test_plan_without_state_sends_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    fake = FakeVco()
    assert main(["plan", str(HUB_AND_SPOKES)], client=fake.client()) == 0
    golden = HUB_AND_SPOKES.with_name("hub_and_spokes.plan.txt")
    assert capsys.readouterr().out == golden.read_text()
    assert fake.calls == []
