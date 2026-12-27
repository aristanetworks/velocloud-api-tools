import pickle
from typing import Annotated

import pytest
from pyvelo.core import Alias, JsonRpcResponse, PaginatedResult, VcoModel, wire_name


class PeerRow(VcoModel):
    peer_name: str
    md5_key: Annotated[str, Alias("MD5Key")] = ""


def test_a_page_and_an_answer_survive_pickling() -> None:
    page = PaginatedResult[PeerRow].model_validate(
        {"data": [{"peerName": "a"}], "metaData": {"more": False}}
    )
    answer = JsonRpcResponse[PeerRow].model_validate(
        {"jsonrpc": "2.0", "id": 1, "result": {"peerName": "a"}}
    )
    assert pickle.loads(pickle.dumps(page)) == page
    assert pickle.loads(pickle.dumps(answer)) == answer


def test_wire_name_is_the_key_a_field_is_written_under() -> None:
    assert wire_name(PeerRow, "peer_name") == "peerName"
    assert wire_name(PeerRow, "md5_key") == "MD5Key"
    with pytest.raises(ValueError, match="PeerRow has no field 'nope'"):
        _ = wire_name(PeerRow, "nope")
