import asyncio
import os
import sys
from pathlib import Path

import pytest
from pyvelo.config.providers import CommandProvider
from pyvelo.engine.secrets import ProviderFailed


async def test_the_command_gets_the_key_as_its_last_argument() -> None:
    provider = CommandProvider(
        [sys.executable, "-c", "import sys; print('v-' + sys.argv[1])"]
    )
    assert await provider.value("wan/S12/ppp") == "v-wan/S12/ppp"


async def test_only_the_final_newline_is_stripped() -> None:
    provider = CommandProvider(
        [sys.executable, "-c", "import sys; sys.stdout.write('a\\n\\n')"]
    )
    assert await provider.value("k") == "a\n"


async def test_empty_output_is_an_empty_secret() -> None:
    provider = CommandProvider([sys.executable, "-c", "pass"])
    assert await provider.value("k") == ""


async def test_a_failing_command_is_no_answer_and_says_nothing_of_its_output() -> None:
    provider = CommandProvider(
        [sys.executable, "-c", "import sys; print('leak'); sys.exit(3)"]
    )
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("k")
    assert raised.value.key == "k"
    assert raised.value.status == 3
    assert "leak" not in str(raised.value)
    assert "leak" not in repr(raised.value)


async def test_a_slow_command_times_out() -> None:
    provider = CommandProvider(
        [sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2
    )
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("k")
    assert raised.value.status is None


async def test_output_that_is_not_utf8_fails_without_its_bytes() -> None:
    provider = CommandProvider(
        [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'\\xffs3cret')"]
    )
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("k")
    assert (raised.value.key, raised.value.status) == ("k", None)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None
    assert "s3cret" not in str(raised.value)
    assert "s3cret" not in repr(raised.value)
    assert "s3cret" not in repr(raised.value.args)


async def test_a_key_the_command_cannot_take_fails() -> None:
    provider = CommandProvider([sys.executable, "-c", "pass"])
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("a\0b")
    assert (raised.value.key, raised.value.status) == ("a\0b", None)


async def test_a_missing_command_fails(tmp_path: Path) -> None:
    provider = CommandProvider([str(tmp_path / "absent")])
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("k")
    assert (raised.value.key, raised.value.status) == ("k", None)


async def test_a_command_that_cannot_run_fails(tmp_path: Path) -> None:
    script = tmp_path / "script"
    script.write_text("#!/bin/sh\n")
    provider = CommandProvider([str(script)])
    with pytest.raises(ProviderFailed) as raised:
        await provider.value("k")
    assert (raised.value.key, raised.value.status) == ("k", None)


async def test_a_cancelled_ask_kills_the_command(tmp_path: Path) -> None:
    pid_file = tmp_path / "pid"
    provider = CommandProvider(
        [
            sys.executable,
            "-c",
            (
                "import os, sys, time; open(sys.argv[1], 'w').write(str(os.getpid()));"
                " time.sleep(30)"
            ),
            str(pid_file),
        ]
    )
    task = asyncio.create_task(provider.value("k"))
    for _ in range(200):
        if pid_file.exists() and pid_file.read_text():
            break
        await asyncio.sleep(0.05)
    pid = int(pid_file.read_text())
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
