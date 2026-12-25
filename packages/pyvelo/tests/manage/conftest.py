import os
from functools import partial
from pathlib import Path
from typing import get_args

import pytest
from fake_vco import FakeVco
from hub_role_ways import Start, WayName, started
from hypothesis import settings
from lab_stages import SPOKE_EDGES_STAGE
from manage_testing import MockVcoClientFactory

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
