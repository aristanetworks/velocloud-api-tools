from pyvelo.client.enums.edge import EdgeState, GetEdgeWith
from pyvelo.client.schemas.edge import EdgeObject, GetEdge


def test_a_result_holds_the_member_and_writes_the_same_json() -> None:
    edge = EdgeObject.model_validate({"edgeState": "OFFLINE"})
    assert edge.edge_state is EdgeState.OFFLINE
    assert edge.model_dump(mode="json", exclude_unset=True) == {"edgeState": "OFFLINE"}


def test_a_request_holds_the_member_and_sends_its_value() -> None:
    request = GetEdge(id_=7, with_=[GetEdgeWith.SITE])
    assert request.with_ == [GetEdgeWith.SITE]
    assert isinstance(request.with_, list)
    assert type(request.with_[0]) is GetEdgeWith
    assert '"with":["site"]' in request.model_dump_json(exclude_unset=True)
