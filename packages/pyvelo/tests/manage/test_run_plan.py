import asyncio
import io
import sys
from collections.abc import Awaitable, Callable
from dataclasses import replace
from ipaddress import IPv4Network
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
from schedule_edits import SPOKE_FILE
from schedule_helpers import GROUP, HUB_AND_SPOKES, copy_hub_and_spokes, edit
from state_helpers import contents

REFUSAL: Final = "refused: the token may not do this"
CREATES_THE_GROUP: Final = "create AddressGroup ut1-dc-servers\n"


def add_prefix(folder: Path) -> None:
    edit(folder, GROUP_FILE, "prefixes: [", "prefixes: [10.98.0.0/16, ")


def with_a_prefix_more() -> Documents:
    group = GROUP_ONLY.address_groups[GROUP.name]
    more = (*group.prefixes, IPv4Network("10.98.0.0/16"))
    changed = group.model_copy(update={"prefixes": more})
    return replace(GROUP_ONLY, address_groups={GROUP.name: changed})


def leave_group(folder: Path) -> None:
    (folder / GROUP_FILE).unlink()
    with (folder / "target.yaml").open("a") as file:
        _ = file.write(f"stop_managing:\n  address_groups: [{GROUP.name}]\n")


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
    assert "Edge ut1-spoke-2: the next apply sets high availability" in planned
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
        report = await run(with_a_prefix_more(), fake.client(), store, refuse)
    assert report.refused == REFUSAL
    assert not report.ok
    assert [planned.plan for planned in given] == [report.plan]
    assert writes(fake) == sent
    assert contents(tmp_path) == before
    with opened_store(tmp_path, "lab") as store:
        _ = await run(with_a_prefix_more(), fake.client(), store, lambda _: None)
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
