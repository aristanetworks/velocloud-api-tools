import itertools
import json
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, TypedDict, Unpack

import httpx2
from pydantic import MISSING
from pyvelo.client.schemas.event import GetEnterpriseEventsItem
from pyvelo.core import PaginatedResult, missing_or
from pyvelo.core.envelopes import PaginationMetadata

EVENT_TIME = datetime(2026, 1, 1, tzinfo=UTC)

_IDS = itertools.count(1)


class EventRowFields(TypedDict, total=False):
    id_: int | None
    logical_id: uuid.UUID
    event_time: datetime
    created: datetime
    event: str
    category: str
    severity: str
    message: str
    edge_name: str
    edge_id: int


def _wire_time(when: datetime) -> str:
    return when.astimezone(UTC).isoformat().replace("+00:00", "Z")


def event_wire(**fields: Unpack[EventRowFields]) -> dict[str, Any]:
    event_time = fields.get("event_time", EVENT_TIME)
    id_ = fields.get("id_", next(_IDS))
    row: dict[str, Any] = {
        "logicalId": str(fields.get("logical_id", uuid.uuid4())),
        "enterpriseName": "test-ent",
        "created": _wire_time(
            fields.get("created", event_time + timedelta(minutes=10))
        ),
        "eventTime": _wire_time(event_time),
        "event": fields.get("event", "EDGE_DOWN"),
        "category": fields.get("category", "SYSTEM"),
        "severity": fields.get("severity", "CRITICAL"),
        "message": fields.get("message", "Edge went down"),
        "detail": "{}",
        "edgeName": fields.get("edge_name", "edge-1"),
        "edgeId": fields.get("edge_id", 100),
    }
    return row if id_ is None else {**row, "id": id_}


def event_item(**fields: Unpack[EventRowFields]) -> GetEnterpriseEventsItem:
    return GetEnterpriseEventsItem.model_validate(event_wire(**fields))


def newest_first_page(
    rows: Sequence[GetEnterpriseEventsItem],
    *,
    recent: Callable[[GetEnterpriseEventsItem], bool],
    limit: int,
    offset: int,
) -> PaginatedResult[GetEnterpriseEventsItem]:
    ordered = sorted(
        rows, key=lambda row: (row.event_time, missing_or(row.id_, 0)), reverse=True
    )
    page = sorted(ordered[offset : offset + limit], key=lambda row: not recent(row))
    more = offset + limit < len(ordered)
    return PaginatedResult[GetEnterpriseEventsItem](
        metadata=PaginationMetadata(
            limit=limit, more=more, next_page_link=str(offset + limit) if more else None
        ),
        data=[
            row.model_copy(
                update={"edge_id": MISSING} | ({} if recent(row) else {"id_": MISSING})
            )
            for row in page
        ],
    )


def _wire_moment(value: str | int) -> datetime:
    if isinstance(value, int):
        return datetime.fromtimestamp(value / 1000, tz=UTC)
    return datetime.fromisoformat(value)


def _listed(row: dict[str, Any], params: dict[str, Any]) -> bool:
    edges = params.get("edgeId")
    if edges is not None and row["edgeId"] not in (
        edges if isinstance(edges, list) else [edges]
    ):
        return False
    clauses: list[dict[str, Any]] = params.get("filters", {}).get("and", [])
    assert all(clause["operator"] == "in" for clause in clauses)
    return all(row[clause["field"]] in clause["value"] for clause in clauses)


@dataclass
class EventsVco:
    rows: Sequence[dict[str, Any]]
    failing: bool = False
    requests: list[dict[str, Any]] = field(default_factory=list[dict[str, Any]])

    def sent(self, method: str) -> list[dict[str, Any]]:
        return [body["params"] for body in self.requests if body["method"] == method]

    def _result(self, method: str, params: dict[str, Any]) -> object:
        if method == "event/getEnterpriseEvents":
            return {
                "data": [],
                "metaData": {"limit": params["filter"]["limit"], "more": False},
            }
        interval = params["interval"]
        start, end = _wire_moment(interval["start"]), _wire_moment(interval["end"])
        selected = sorted(
            (
                row
                for row in self.rows
                if start <= _wire_moment(row["eventTime"]) <= end
                and _listed(row, params)
            ),
            key=lambda row: _wire_moment(row["eventTime"]),
        )
        if params.get("_count"):
            return {"count": len(selected)}
        return {"data": selected, "metaData": {"limit": params["limit"], "more": False}}

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body: dict[str, Any] = json.loads(request.content)
        self.requests.append(body)
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": body["id"]}
        if self.failing and body["method"] == "event/getEnterpriseEventsList":
            reply["error"] = {"code": -32000, "message": "boom"}
        else:
            reply["result"] = self._result(body["method"], body["params"])
        return httpx2.Response(200, json=reply)
