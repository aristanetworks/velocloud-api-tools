import logging
import os
import signal
from collections.abc import Callable, Generator
from functools import partial
from pathlib import Path
from typing import get_args

import pytest
from fake_vco import FakeVco
from hub_role_ways import Start, WayName, started
from hypothesis import settings
from lab_stages import SPOKE_EDGES_STAGE
from manage_testing import MockVcoClientFactory
from saved_token_runs import Runs
from tls_support import Certificates, tls_server
from token_command_helpers import Commands, fingerprint
from token_vco import LevelName, Token

settings.register_profile("deep", max_examples=500, deadline=None)
if os.environ.get("HYPOTHESIS_PROFILE") == "deep":
    settings.load_profile("deep")


@pytest.fixture
async def mock_vco_client() -> MockVcoClientFactory:
    return MockVcoClientFactory()


@pytest.fixture
def fake() -> FakeVco:
    return FakeVco(SPOKE_EDGES_STAGE)


@pytest.fixture(params=get_args(WayName.__value__))
def start(request: pytest.FixtureRequest, tmp_path: Path) -> Start:
    name: WayName = request.param
    return partial(started, name, tmp_path)


@pytest.fixture
def commands(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    certificates: Certificates,
    caplog: pytest.LogCaptureFixture,
) -> Generator[Commands]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    caplog.set_level(logging.DEBUG)
    made = Commands(capsys, monkeypatch)
    with tls_server(certificates.self_signed, made.answer) as host:
        made.host = host
        made.trusted = fingerprint(certificates.self_signed)
        yield made
    formatter = logging.Formatter()
    logged = [formatter.format(record) for record in caplog.get_records("call")]
    made.assert_secrets_hidden(logged)


@pytest.fixture
def runs(
    commands: Commands,
    certificates: Certificates,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Runs:
    for name in ("VCO_HOST", "VCO_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    return Runs(commands, certificates, tmp_path)


@pytest.fixture
def in_variables(
    runs: Runs, certificates: Certificates, monkeypatch: pytest.MonkeyPatch
) -> Callable[[LevelName], Token]:
    def put(level: LevelName) -> Token:
        token = runs.commands.vco.add_token(level)
        monkeypatch.setenv("SSL_CERT_FILE", str(certificates.self_signed.certificate))
        monkeypatch.setenv("VCO_HOST", runs.commands.host)
        monkeypatch.setenv("VCO_TOKEN", token.value)
        runs.commands.vco.probed_for_an_enterprise = True
        return token

    return put


@pytest.fixture
def interrupts() -> Generator[None]:
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)
