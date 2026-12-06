from unittest.mock import AsyncMock

import pytest
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.configuration import (
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
    GetConfiguration,
    InsertConfigurationModuleResult,
)
from pyvelo.client.schemas.edge import DeleteEdge
from pyvelo.core import RowsModifiedConfirmation
from pyvelo.core.fields import ConfigContext
from pyvelo.testing import ModuleStore

from ._type_support import MockVcoClientFactory

UPDATE = "configuration/updateConfigurationModule"


class TestUpdateConfigurationModuleErrors:
    async def test_raises_on_error_field(self) -> None:
        """update_configuration_module should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModifiedConfirmation.model_validate(
            {"error": "module not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="update configuration module"):
            _ = await client.update_configuration_module(AsyncMock())

    async def test_success_returns_none(self) -> None:
        """update_configuration_module should return None on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModifiedConfirmation.model_validate({"rows": 1})
        client.portal = AsyncMock(return_value=success_result)

        result = await client.update_configuration_module(AsyncMock())
        assert result is None


class TestInsertConfigurationModuleErrors:
    async def test_raises_on_error_field(self) -> None:
        """insert_configuration_module should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = InsertConfigurationModuleResult.model_validate(
            {"id": 0, "error": "duplicate module", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="insert configuration module"):
            _ = await client.insert_configuration_module(AsyncMock())

    async def test_success_returns_result(self) -> None:
        """insert_configuration_module should return the result on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = InsertConfigurationModuleResult.model_validate(
            {"id": 42, "rows": 1}
        )
        client.portal = AsyncMock(return_value=success_result)

        result = await client.insert_configuration_module(AsyncMock())
        assert result.id_ == 42


class TestGetConfiguration:
    """get_configuration learns the layer from the name of the answer."""

    async def test_edge_specific_profile_is_an_edge_configuration(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        store = ModuleStore()
        store.add_configuration({"id": 10, "name": "Edge Specific Profile"})
        client = await mock_vco_client(store)

        config = await client.get_configuration(GetConfiguration(id_=10))
        assert type(config) is EdgeConfiguration
        assert config.config_context is ConfigContext.EDGE

    async def test_profile_name_is_a_profile_configuration(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        store = ModuleStore()
        store.add_configuration({"id": 20, "name": "Quick Start Profile"})
        client = await mock_vco_client(store)

        config = await client.get_configuration(GetConfiguration(id_=20))
        assert type(config) is EnterpriseConfigurationProfile
        assert config.config_context is ConfigContext.PROFILE


class TestDeleteEdgeErrors:
    async def test_raises_on_error_field(self) -> None:
        """delete_edge should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModifiedConfirmation.model_validate(
            {"error": "edge not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="delete edge"):
            await client.delete_edge(AsyncMock())

    @pytest.mark.parametrize("answer", [{"rows": 1}, {"rows": 0}, {}])
    async def test_success_returns_none(self, answer: dict[str, int]) -> None:
        """The direct delete operation preserves its return for any row count."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModifiedConfirmation.model_validate(answer)
        client.portal = AsyncMock(return_value=success_result)
        client.portal_paginated_list = AsyncMock(return_value=[])

        result = await client.delete_edge(DeleteEdge(id_=1))
        assert result is None
        client.portal_paginated_list.assert_not_awaited()
