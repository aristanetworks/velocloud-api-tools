from typing import Any, Final

import pytest
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.testing import MockVcoClient

PROBED: Final[dict[str, Any]] = {"enterpriseId": 1, "key": "{ENCRYPTED}abc"}


async def test_decode_returns_the_plain_text_the_vco_answers() -> None:
    client = MockVcoClient()
    client.store.object_store.ciphertexts["{ENCRYPTED}abc"] = "pl4in"
    assert await client.decode_enterprise_key(1, "{ENCRYPTED}abc") == "pl4in"


async def test_decode_sends_the_probed_parameters() -> None:
    client = MockVcoClient()
    client.store.object_store.ciphertexts["{ENCRYPTED}abc"] = "pl4in"
    await client.decode_enterprise_key(1, "{ENCRYPTED}abc")
    method, params = client.store.requests[-1]
    assert method == "enterprise/decodeEnterpriseKey"
    assert params == PROBED


async def test_an_unknown_ciphertext_raises_the_client_error() -> None:
    client = MockVcoClient()
    with pytest.raises(VcoOperationError):
        await client.decode_enterprise_key(1, "{ENCRYPTED}nope")
