import errno
import fcntl
import json
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import group_folder
from fake_vco import FakeVco
from pyvelo.manage.__main__ import main
from pyvelo.manage.state import State, StateError
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_lock import save_lock
from schedule_helpers import GROUP, HUB, SPOKE
from state_helpers import (
    LIMIT,
    assigned,
    contents,
    needs_permissions,
    owned,
    started,
    stored,
)

STILL_WAITING: Final = 0.3
HELD_UNTIL_KILLED: Final = """
import signal, sys
signal.alarm(60)
from pathlib import Path
from pyvelo.manage.state_files import opened_store
with opened_store(Path(sys.argv[1]), "lab"):
    print("open", flush=True)
    signal.pause()
"""
WITHOUT_FILE_LOCKS: Final = """
import sys
sys.modules["fcntl"] = None
from pathlib import Path
import pyvelo.manage.draft
from pyvelo.manage.state import StateError
from pyvelo.manage.state_files import opened_store
try:
    with opened_store(Path(sys.argv[1]), "lab"):
        pass
except StateError as error:
    print(error)
"""


def set_group(root: Path, number: int = 7) -> None:
    with opened_store(root, "lab") as store:
        assigned(store).set_id(GROUP, number)


def test_a_save_lock_is_free_once_left(tmp_path: Path) -> None:
    def take() -> None:
        with save_lock(tmp_path, shared=False):
            pass

    take()
    started(take).result(LIMIT)


def test_a_second_run_is_refused_while_the_first_is_open(tmp_path: Path) -> None:
    with opened_store(tmp_path, "lab") as store:
        with (
            pytest.raises(StateError, match="another run is using the state of lab"),
            opened_store(tmp_path, "lab"),
        ):
            pass
        assigned(store).set_id(GROUP, 7)
    assert stored(tmp_path).ids == {GROUP: 7}


def test_a_refused_run_changes_no_file(tmp_path: Path) -> None:
    with opened_store(tmp_path, "lab"):
        (tmp_path / "lab/.tmp-x").write_text("a")
        before = contents(tmp_path)
        with pytest.raises(StateError, match="another run"):
            set_group(tmp_path)
        assert contents(tmp_path) == before


def test_another_target_is_not_blocked(tmp_path: Path) -> None:
    with opened_store(tmp_path, "lab"), opened_store(tmp_path, "other") as store:
        assigned(store).set_id(GROUP, 7)
    assert stored(tmp_path, "other").ids == {GROUP: 7}


@pytest.mark.parametrize("error", [KeyboardInterrupt, OSError])
def test_a_run_that_ends_in_an_error_frees_the_state(
    tmp_path: Path, error: type[BaseException]
) -> None:
    with pytest.raises(error), opened_store(tmp_path, "lab"):
        raise error
    set_group(tmp_path)
    assert stored(tmp_path).ids == {GROUP: 7}


def test_the_lock_goes_with_a_killed_process(tmp_path: Path) -> None:
    command = [sys.executable, "-c", HELD_UNTIL_KILLED, str(tmp_path)]
    with subprocess.Popen(  # noqa: S603  # runs this file's own script
        command, stdout=subprocess.PIPE, text=True
    ) as child:
        try:
            assert child.stdout is not None
            assert child.stdout.readline() == "open\n"
            with pytest.raises(StateError, match="another run"):
                set_group(tmp_path)
        finally:
            child.kill()
    set_group(tmp_path)
    assert stored(tmp_path).ids == {GROUP: 7}


def test_a_reader_waits_for_a_save_and_sees_it_whole(tmp_path: Path) -> None:
    with opened_store(tmp_path, "lab") as store:
        assigned(store).set_id(SPOKE, 1)
        store.set_id(HUB, 2)
    ids = tmp_path / "lab/ids.yaml"
    with save_lock(tmp_path / "lab", shared=False):
        ids.write_text("Profile ut1-spoke: 5\n")
        reader = started(lambda: stored(tmp_path))
        with pytest.raises(TimeoutError):
            _ = reader.result(STILL_WAITING)
        ids.write_text("Profile ut1-spoke: 5\nProfile ut1-hub: 6\n")
    assert reader.result(LIMIT) == owned(
        State(None, {SPOKE: 5, HUB: 6}, frozenset(), {}, {})
    )


def test_readers_share_and_a_save_waits_for_them(tmp_path: Path) -> None:
    set_group(tmp_path)
    with opened_store(tmp_path, "lab") as store:
        with save_lock(tmp_path / "lab", shared=True):
            save = started(lambda: store.set_id(GROUP, 8))
            with pytest.raises(TimeoutError):
                save.result(STILL_WAITING)
            assert started(lambda: stored(tmp_path)).result(LIMIT).ids == {GROUP: 7}
        save.result(LIMIT)
    assert stored(tmp_path).ids == {GROUP: 8}


def test_finishing_a_stopped_save_waits_for_readers(tmp_path: Path) -> None:
    set_group(tmp_path)
    journal = {"files": {"ids.yaml": "AddressGroup ut1-dc-servers: 8\n"}}
    (tmp_path / "lab/saving.json").write_text(json.dumps(journal))
    before = contents(tmp_path)
    with save_lock(tmp_path / "lab", shared=True):
        opening = started(lambda: set_group(tmp_path, 9))
        with pytest.raises(TimeoutError):
            opening.result(STILL_WAITING)
        assert contents(tmp_path) == before
    opening.result(LIMIT)
    assert stored(tmp_path).ids == {GROUP: 9}


@pytest.mark.parametrize("verb", [["apply"], ["rollback", "--all"]])
def test_a_command_on_state_in_use_is_refused_before_anything_else(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], verb: list[str]
) -> None:
    fake, (name, *words) = FakeVco(), verb
    options = ["--state", str(tmp_path), "--commit", "c1"]
    command = [name, str(group_folder(tmp_path)), *words, *options]
    with opened_store(tmp_path, "lab"):
        assert main(command, client=fake.client()) == 3
    assert capsys.readouterr().out == (
        "refused: another run is using the state of lab; wait for it to finish\n"
    )
    assert fake.calls == []


def test_a_mistyped_rollback_is_refused_and_creates_no_folder(tmp_path: Path) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    options = ["--state", str(state), "--commit", "c1"]
    command = ["rollback", str(group_folder(tmp_path)), "no-such-word", *options]
    assert main(command, client=fake.client()) == 3
    assert not state.exists()
    assert fake.calls == []


@needs_permissions
def test_drift_reads_a_folder_it_cannot_write(tmp_path: Path) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    common = [str(group_folder(tmp_path)), "--state", str(state)]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    before = contents(state)
    paths = [state / "lab", *(state / "lab").rglob("*")]
    for path in paths:
        path.chmod(0o500 if path.is_dir() else 0o400)
    try:
        assert main(["drift", *common], client=fake.client()) == 0
        assert contents(state) == before
    finally:
        for path in paths:
            path.chmod(0o700)


@pytest.mark.parametrize("use", [stored, set_group], ids=["read", "opened"])
def test_a_file_system_without_locks_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use: Callable[[Path], object]
) -> None:
    set_group(tmp_path)

    def unsupported(_descriptor: int, _operation: int) -> None:
        raise OSError(errno.EOPNOTSUPP, "Operation not supported")

    monkeypatch.setattr(fcntl, "flock", unsupported)
    with pytest.raises(
        StateError,
        match=r"^lab: the file system cannot lock it: Operation not supported$",
    ):
        _ = use(tmp_path)


def test_the_engine_imports_without_file_locks(tmp_path: Path) -> None:
    command = [sys.executable, "-c", WITHOUT_FILE_LOCKS, str(tmp_path)]
    child = subprocess.run(  # noqa: S603  # runs this file's own script
        command, capture_output=True, text=True, timeout=LIMIT, check=False
    )
    assert (child.stdout, child.stderr) == (
        "state folders need Linux or macOS\n",
        "",
    )
    assert [*tmp_path.iterdir()] == []
