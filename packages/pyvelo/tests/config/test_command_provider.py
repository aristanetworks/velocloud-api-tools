import sys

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
