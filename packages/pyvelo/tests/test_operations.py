"""Tests for operation logic paths.

Most of these tests mock at the VcoClient.portal() level to avoid constructing
deeply-nested configuration data models.
"""

from unittest.mock import AsyncMock

import pytest
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import RowsModifiedConfirmation


class TestUpdateConfigurationModuleErrors:
    async def test_raises_on_error_field(self) -> None:
        """update_configuration_module should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModifiedConfirmation.model_validate(
            {"error": "module not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="update configuration module"):
            _ = await client.configuration.update_configuration_module(AsyncMock())

    async def test_success_returns_none(self) -> None:
        """update_configuration_module should return None on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModifiedConfirmation.model_validate({"rows": 1})
        client.portal = AsyncMock(return_value=success_result)

        result = await client.configuration.update_configuration_module(AsyncMock())
        assert result is None


class TestDeleteEdgeErrors:
    async def test_raises_on_error_field(self) -> None:
        """delete_edge should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModifiedConfirmation.model_validate(
            {"error": "edge not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="delete edge"):
            await client.edge.delete_edge.send(AsyncMock())

    async def test_success_returns_none(self) -> None:
        """delete_edge should return None on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModifiedConfirmation.model_validate({"rows": 1})
        client.portal = AsyncMock(return_value=success_result)

        result = await client.edge.delete_edge.send(AsyncMock())
        assert result is None
