"""The activation of the edges a state holds: its state in the VCO, its key and expiry.

waiting = a device can still be activated as the edge, with the edge's key.
"""

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, NamedTuple

from pydantic import MISSING, SecretStr

from pyvelo.client.enums.edge import ActivationState, EdgeField
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.manage.columns import aligned
from pyvelo.manage.model import ResourceKey, Target
from pyvelo.manage.observe import ObserveError, checked_read
from pyvelo.manage.plan_run import checked_enterprise
from pyvelo.manage.selection import EVERYTHING, Named, Selection, SelectionRefused
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store

_WAITING: Final = frozenset(
    {ActivationState.PENDING, ActivationState.REACTIVATION_PENDING}
)
_EDGES_A_PAGE: Final = 200
_FIELDS: Final = (
    EdgeField.ID,
    EdgeField.NAME,
    EdgeField.ACTIVATION_STATE,
    EdgeField.ACTIVATION_KEY,
    EdgeField.ACTIVATION_KEY_EXPIRES,
)
_NO_ID: Final = "the state has no ID for it; apply the files first"


class EdgeActivation(NamedTuple):
    """An edge's activation, with its key only where a device can use it now."""

    name: str
    state: ActivationState | None
    """None when the edge is not in the VCO."""
    key: SecretStr | None
    expires: datetime | None
    """When the key stops working, or did; None unless the edge is waiting."""


def _every_edge(state: State) -> dict[str, int]:
    return {key.name: id_ for key, id_ in state.ids.items() if key.kind == "Edge"}


def _naming_problem(one: Named, edges: Mapping[str, int]) -> str | None:
    if one.key.kind != "Edge":
        return f"{one.key.label}: only an edge has an activation key"
    if one.path:
        return f"{one.label}: name the edge without a field"
    if one.key.name not in edges:
        return f"{one.key.label}: {_NO_ID}"
    return None


def edges_left_out(selection: Selection, state: State) -> list[str]:
    """Why `--all` leaves out each edge whose create was sent, but got no ID yet."""
    if selection != EVERYTHING:
        return []
    labels = sorted(key.label for key in state.pending if key.kind == "Edge")
    return [f"{label}: {_NO_ID}" for label in labels]


def edges_named(selection: Selection, state: State) -> dict[str, int]:
    """The recorded ID of each edge that *selection* names; raises SelectionRefused.

    It is empty for `--all` when every edge is one of `edges_left_out`.
    """
    edges = _every_edge(state)
    if selection == EVERYTHING:
        if not edges and not edges_left_out(selection, state):
            raise SelectionRefused(
                ("the state has no ID for any edge; apply the files first",)
            )
        return edges
    problems = [
        problem
        for one in selection
        if (problem := _naming_problem(one, edges)) is not None
    ]
    if problems:
        raise SelectionRefused(tuple(dict.fromkeys(problems)))
    return {one.key.name: edges[one.key.name] for one in selection}


async def read_activations(
    client: VcoClientProtocol,
    target: Target,
    state: State,
    edges: Mapping[str, int],
    *,
    now: datetime,
) -> list[EdgeActivation]:
    """The activation of each of *edges*, by name; ObserveError if a read fails.

    *edges* = the recorded ID of each edge, by its name in *state*.
    """
    enterprise_id = await checked_enterprise(target, client, Store(state))
    request = GetEnterpriseEdges(
        enterprise_id=enterprise_id,
        edge_ids=MISSING if edges == _every_edge(state) else sorted(edges.values()),
        fields_needed=[*_FIELDS],
        limit=_EDGES_A_PAGE,
    )
    rows = await checked_read(
        "the edges' activation",
        client.enterprise.get_enterprise_edges.where(EVERY_EDGE_STATE).send(request),
    )
    by_id = {row.id_: row for row in rows}
    return [_activation(name, by_id.get(edges[name]), now) for name in sorted(edges)]


def _activation(
    name: str, row: GetEnterpriseEdgesItem | None, now: datetime
) -> EdgeActivation:
    if row is None:
        return EdgeActivation(name, None, None, None)
    if not isinstance(row.activation_state, str):
        raise ObserveError(f"cannot read edge {name!r}: it has no activation state")
    state = ActivationState(row.activation_state)
    if state not in _WAITING or not isinstance(row.activation_key, str):
        return EdgeActivation(name, state, None, None)
    key = SecretStr(row.activation_key)
    expires = row.activation_key_expires
    if not isinstance(expires, datetime):
        return EdgeActivation(name, state, key, None)
    return EdgeActivation(name, state, key if expires > now else None, expires)


def activations_text(found: Sequence[EdgeActivation]) -> str:
    """A line for each edge, which holds its key where a device can use it."""
    rows = [
        (ResourceKey("Edge", one.name).label, _state_told(one.state), _key_told(one))
        for one in found
    ]
    return f"{aligned(rows)}\n"


def _state_told(state: ActivationState | None) -> str:
    return "not in the VCO" if state is None else state.lower().replace("_", " ")


def _key_told(one: EdgeActivation) -> str:
    day = None if one.expires is None else one.expires.astimezone(UTC).date()
    if one.key is None:
        return "" if day is None else f"key expired on {day}"
    told = f"key {one.key.get_secret_value()}"
    return told if day is None else f"{told}  until {day}"


def activations_json(found: Sequence[EdgeActivation]) -> str:
    """A JSON list of the edges, with null for each key that the text does not show."""
    rows = [
        {
            "edge": one.name,
            "state": one.state,
            "key": None if one.key is None else one.key.get_secret_value(),
            "expires": None if one.expires is None else one.expires.isoformat(),
        }
        for one in found
    ]
    return json.dumps(rows, indent=2) + "\n"
