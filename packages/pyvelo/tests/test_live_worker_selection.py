"""Exercise the test runner with synthetic cases and no Orchestrator."""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parents[2]
_PROBE = """\
from pathlib import Path

import pytest


def record(name, worker_id):
    Path(name).write_text(worker_id)


def test_unit(worker_id):
    record("unit", worker_id)


@pytest.mark.slow
def test_slow(worker_id):
    record("slow", worker_id)
"""
_LIVE_PROBE = """\
from pathlib import Path

import pytest

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]


async def test_read(worker_id):
    Path("read").write_text(worker_id)


@pytest.mark.live_write
async def test_write(worker_id):
    Path("write").write_text(worker_id)
"""


@pytest.mark.parametrize(
    ("args", "selected", "runner"),
    [
        (("-m", "integration"), ("read", "write"), "master"),
        ((".", "-m", "integration"), ("read", "write"), "master"),
        (("-m", "integration", "-n", "2"), ("read", "write"), "master"),
        (("-m", "integration", "-n", "auto"), ("read", "write"), "master"),
        (("-m", "integration", "-n", "logical"), ("read", "write"), "master"),
        (
            ("-m", "integration or not live_write"),
            ("unit", "slow", "read", "write"),
            "master",
        ),
        (("-m", "integration and not live_write"), ("read",), "master"),
        (("-m", "live_write"), ("write",), "master"),
        (
            ("packages/pyvelo/tests/integration/test_probe.py", "-m", ""),
            ("read", "write"),
            "master",
        ),
        (("-m", "asyncio"), ("read", "write"), "master"),
        (
            (
                "-m",
                'asyncio(loop_scope="session") and not asyncio(loop_scope="function")',
            ),
            ("read", "write"),
            "master",
        ),
        ((), ("unit",), "worker"),
        (("-m", "not asyncio"), ("unit", "slow"), "worker"),
        (("-m", "slow", "-n0"), ("slow",), "master"),
    ],
    ids=[
        "default-workers",
        "root-path",
        "numeric-workers",
        "auto-workers",
        "logical-workers",
        "mixed",
        "read-only",
        "write-only",
        "live-path",
        "asyncio-selection",
        "asyncio-keyword-selection",
        "default-unit",
        "non-async-unit",
        "serial-slow",
    ],
)
def test_live_worker_selection(
    tmp_path: Path, args: tuple[str, ...], selected: tuple[str, ...], runner: str
) -> None:
    tests = tmp_path / "packages/pyvelo/tests"
    shutil.copytree(
        _TESTS,
        tests,
        ignore=shutil.ignore_patterns("test_*.py", "integration", "__pycache__"),
    )
    (tests / "integration").mkdir()
    for config in ("conftest.py", "pyproject.toml"):
        shutil.copyfile(_ROOT / config, tmp_path / config)
    (tests / "test_probe.py").write_text(_PROBE)
    (tests / "integration/test_probe.py").write_text(_LIVE_PROBE)

    result = subprocess.run(  # noqa: S603 - args are fixed pytest options.
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "xdist.plugin",
            "-p",
            "pytest_asyncio.plugin",
            *args,
        ],
        cwd=tmp_path,
        env={
            "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
            "PYTEST_XDIST_AUTO_NUM_WORKERS": "2",
            "PYTHONPATH": str(_ROOT / "packages/pyvelo/src"),
        },
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    actual = {
        name: (tmp_path / name).read_text()
        for name in ("unit", "slow", "read", "write")
        if (tmp_path / name).exists()
    }
    assert set(actual) == set(selected)
    if runner == "master":
        assert set(actual.values()) == {"master"}
    else:
        assert all(worker.startswith("gw") for worker in actual.values())
