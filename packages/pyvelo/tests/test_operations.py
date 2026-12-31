"""Tests for operation logic paths.

Most of these tests mock at the VcoClient.portal() level to avoid constructing
deeply-nested configuration data models.
"""

from unittest.mock import AsyncMock

import httpx2
import pytest
from pyvelo.client import VcoClient
from pyvelo.client.endpoints import RowsModified
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.pki import RenewEdgeCertificateResult
from pyvelo.testing import make_jsonrpc_response

from ._client_support import make_client
from ._type_support import JsonObject


class TestUpdateConfigurationModuleErrors:
    async def test_raises_on_error_field(self) -> None:
        """update_configuration_module should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModified.model_validate(
            {"error": "module not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="update configuration module"):
            _ = await client.configuration.update_configuration_module(AsyncMock())

    async def test_success_returns_none(self) -> None:
        """update_configuration_module should return None on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModified.model_validate({"rows": 1})
        client.portal = AsyncMock(return_value=success_result)

        result = await client.configuration.update_configuration_module(AsyncMock())
        assert result is None


class TestDeleteEdgeErrors:
    async def test_raises_on_error_field(self) -> None:
        """delete_edge should raise when result.error is set."""
        client = VcoClient("test.velocloud.net", "test-token")

        error_result = RowsModified.model_validate(
            {"error": "edge not found", "rows": 0}
        )
        client.portal = AsyncMock(return_value=error_result)

        with pytest.raises(VcoOperationError, match="delete edge"):
            await client.edge.delete_edge.send(AsyncMock())

    async def test_success_returns_none(self) -> None:
        """delete_edge should return None on success."""
        client = VcoClient("test.velocloud.net", "test-token")

        success_result = RowsModified.model_validate({"rows": 1})
        client.portal = AsyncMock(return_value=success_result)

        result = await client.edge.delete_edge.send(AsyncMock())
        assert result is None


def _answered(result: JsonObject) -> VcoClient:
    return make_client(
        lambda _: httpx2.Response(200, json=make_jsonrpc_response(result))
    )


async def test_a_certificate_renewal_gives_the_vcos_result() -> None:
    renewed = await _answered({"id": 5, "rows": 1}).pki.renew_edge_certificate(
        edge_id=7, enterprise_id=1
    )
    assert renewed == RenewEdgeCertificateResult(id_=5, rows=1)


async def test_a_certificate_renewal_answered_with_an_error_raises() -> None:
    client = _answered({"id": 5, "rows": 1, "error": "not connected"})
    with pytest.raises(VcoOperationError) as caught:
        _ = await client.pki.renew_edge_certificate(edge_id=7, enterprise_id=1)
    assert (caught.value.operation, caught.value.error) == (
        "renew edge certificate",
        "not connected",
    )
