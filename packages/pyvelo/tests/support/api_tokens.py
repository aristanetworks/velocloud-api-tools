import base64
import json
from collections.abc import Mapping
from typing import Final

import httpx2
from pyvelo.core.json import Json, copy_json
from pyvelo.testing import make_jsonrpc_response

TOKEN_UUID: Final = "00000000-0000-0000-0000-00000000aaaa"
AUTHOR: Final = "author@example.invalid"
USER_ID: Final = 7
REFUSED_SCOPE_READS: Final = ("network/getApiTokens", "enterpriseProxy/getApiTokens")
ENTERPRISE_OWNER_READS: Final = (
    "enterprise/getApiTokens",
    "enterpriseUser/getEnterpriseUser",
)


def jwt_with(claims: Mapping[str, Json]) -> str:
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=")
    return f"e30.{payload.decode()}.signature"


TOKEN: Final = jwt_with({"tokenUuid": TOKEN_UUID})
OWNER_ANSWERS: Final[Mapping[str, Json]] = {
    "enterprise/getApiTokens": [
        {
            "tokenUuid": TOKEN_UUID,
            "createdForEnterpriseUserId": USER_ID,
            "enterpriseId": 1,
            "networkId": 1,
        }
    ],
    "enterpriseUser/getEnterpriseUser": {
        "id": USER_ID,
        "username": AUTHOR,
        "email": "someone-else@example.invalid",
    },
}


def refused(message: str) -> httpx2.Response:
    error = {"code": -32603, "message": message}
    return httpx2.Response(200, json=make_jsonrpc_response(error=error))


def token_answer(method: str) -> httpx2.Response | None:
    if method in REFUSED_SCOPE_READS:
        return refused("not allowed for an enterprise token")
    if method in OWNER_ANSWERS:
        result = copy_json(OWNER_ANSWERS[method])
        return httpx2.Response(200, json=make_jsonrpc_response(result))
    return None
