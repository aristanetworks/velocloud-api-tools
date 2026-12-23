import os

import pytest
from hypothesis import settings
from manage_testing import MockVcoClientFactory

settings.register_profile("deep", max_examples=500, deadline=None)
if os.environ.get("HYPOTHESIS_PROFILE") == "deep":
    settings.load_profile("deep")


@pytest.fixture
async def mock_vco_client() -> MockVcoClientFactory:
    return MockVcoClientFactory()
