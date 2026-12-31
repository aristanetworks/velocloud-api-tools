"""The activation of the edges a state holds: shown and changed.

waiting = a device can still be activated as the edge, with the edge's key.
"""

import json
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Final, Literal, NamedTuple

import httpx2
from pydantic import MISSING, SecretStr

from pyvelo.client.connection_errors import connection_error, host_of
from pyvelo.client.enums.edge import ActivationState, EdgeField
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import (
    CancelEdgeReactivation,
    RenewEdgeActivationKey,
    RequestEdgeReactivation,
)
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.manage.columns import aligned
from pyvelo.manage.model import ResourceKey, Target
from pyvelo.manage.observe import CALL_FAILURES, ObserveError, checked_read
from pyvelo.manage.plan_run import checked_enterprise
from pyvelo.manage.rights import Right
from pyvelo.manage.selection import EVERYTHING, Named, Selection, SelectionRefused
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store
from pyvelo.manage.tokens import told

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
    held_key: SecretStr | None
    """The key the VCO holds, also one that no device can use; never shown."""


def _every_edge(state: State) -> dict[str, int]:
    return {key.name: id_ for key, id_ in state.ids.items() if key.kind == "Edge"}


def _naming_problem(one: Named, edges: Mapping[str, int]) -> str | None:
    if one.key.kind != "Edge":
        return f"{one.key.label}: only an edge has an activation key"
    if one.path:
        return f'{one.label}: write "edge NAME" for each edge, without a field'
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
    return await _read_edges(client, enterprise_id, state, edges, now)


async def _read_edges(
    client: VcoClientProtocol,
    enterprise_id: int,
    state: State,
    edges: Mapping[str, int],
    now: datetime,
) -> list[EdgeActivation]:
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
    return [
        _activation_from_row(name, by_id.get(edges[name]), now)
        for name in sorted(edges)
    ]


def _activation_from_row(
    name: str, row: GetEnterpriseEdgesItem | None, now: datetime
) -> EdgeActivation:
    if row is None:
        return EdgeActivation(name, None, None, None, None)
    if not isinstance(row.activation_state, str):
        raise ObserveError(f"cannot read edge {name!r}: it has no activation state")
    state = ActivationState(row.activation_state)
    held = row.activation_key
    key = SecretStr(held) if isinstance(held, str) else None
    if state not in _WAITING or key is None:
        return EdgeActivation(name, state, None, None, key)
    expires = row.activation_key_expires
    if not isinstance(expires, datetime):
        return EdgeActivation(name, state, key, None, key)
    return EdgeActivation(name, state, key if expires > now else None, expires, key)


type ActivationVerb = Literal["reactivate", "cancel", "renew"]

_CREATE_EDGE: Final = Right("CREATE", "EDGE")
_UPDATE_EDGE: Final = Right("UPDATE", "EDGE")


class _Action(NamedTuple):
    """What a verb does with an edge in one state."""

    does: Literal["send", "skip", "refuse"]
    why: str = ""
    """Why nothing is sent."""
    why_expired: str | None = None
    """The same for an edge whose key has expired, if that differs."""

    def reason(self, one: EdgeActivation) -> str:
        expired = one.key is None and one.expires is not None
        return self.why_expired if expired and self.why_expired else self.why


class _VerbRules(NamedTuple):
    """The call of a verb, and the edges it is for."""

    send: Callable[[VcoClientProtocol, int, int], Awaitable[object]]
    """Sends the call for an edge ID and an enterprise ID."""
    right: Right
    """What a token needs for the call."""
    has_effect: Callable[[EdgeActivation, EdgeActivation], bool]
    """Whether the edge, as read before and after the call, shows that it worked."""
    actions: Mapping[ActivationState | None, _Action]
    """By the edge's state; None for an edge that is not in the VCO."""


def _send_reactivation_request(
    client: VcoClientProtocol, edge_id: int, enterprise_id: int
) -> Awaitable[object]:
    return client.edge.request_edge_reactivation.send(
        RequestEdgeReactivation(edge_id=edge_id, enterprise_id=enterprise_id)
    )


def _send_cancellation(
    client: VcoClientProtocol, edge_id: int, enterprise_id: int
) -> Awaitable[object]:
    return client.edge.cancel_edge_reactivation.send(
        CancelEdgeReactivation(id_=edge_id, enterprise_id=enterprise_id)
    )


def _send_renewal(
    client: VcoClientProtocol, edge_id: int, enterprise_id: int
) -> Awaitable[object]:
    return client.edge.renew_edge_activation_key.send(
        RenewEdgeActivationKey(id_=edge_id, enterprise_id=enterprise_id)
    )


def _device_activated_first(before: EdgeActivation, after: EdgeActivation) -> bool:
    # A cancel gives an edge its first key back; an activation leaves the key it used.
    return (
        before.state in _WAITING
        and after.state is ActivationState.ACTIVATED
        and after.held_key == before.held_key
    )


def _waits_with_a_key(_: EdgeActivation, after: EdgeActivation) -> bool:
    return after.state is ActivationState.REACTIVATION_PENDING and after.key is not None


def _has_its_first_key(before: EdgeActivation, after: EdgeActivation) -> bool:
    return after.state is ActivationState.ACTIVATED and not _device_activated_first(
        before, after
    )


def _has_a_new_key(before: EdgeActivation, after: EdgeActivation) -> bool:
    return after.state in _WAITING and after.key not in (None, before.key)


_NO_EFFECT: Final = "the VCO took the call, but the edge does not show it"
_DEVICE_ACTIVATED_FIRST: Final = (
    "a device was activated with the key first, and the edge has that device now"
)
_SEND_CALL: Final = _Action("send")
_NOT_IN_VCO: Final = _Action("refuse", "it is not in the VCO")
_RENEW_HINT: Final = "activation renew makes a new one"
_NEVER_ACTIVATED: Final = "it was never activated"
_NO_DEVICE: Final = "it is not waiting for a device"
_NOT_WAITING: Final = _Action("skip", "it was not waiting for a reactivation")
_VERB_RULES: Final[Mapping[ActivationVerb, _VerbRules]] = {
    "reactivate": _VerbRules(
        _send_reactivation_request,
        _CREATE_EDGE,
        _waits_with_a_key,
        {
            ActivationState.ACTIVATED: _SEND_CALL,
            ActivationState.REACTIVATION_PENDING: _Action(
                "skip", "it was waiting for a reactivation already"
            ),
            ActivationState.PENDING: _Action(
                "refuse",
                f"{_NEVER_ACTIVATED}; activation show prints its key",
                f"{_NEVER_ACTIVATED}, and its key has expired; {_RENEW_HINT}",
            ),
            ActivationState.UNASSIGNED: _Action("refuse", _NEVER_ACTIVATED),
            None: _NOT_IN_VCO,
        },
    ),
    "cancel": _VerbRules(
        _send_cancellation,
        _CREATE_EDGE,
        _has_its_first_key,
        {
            ActivationState.ACTIVATED: _NOT_WAITING,
            ActivationState.REACTIVATION_PENDING: _SEND_CALL,
            ActivationState.PENDING: _NOT_WAITING,
            ActivationState.UNASSIGNED: _NOT_WAITING,
            None: _NOT_IN_VCO,
        },
    ),
    "renew": _VerbRules(
        _send_renewal,
        _UPDATE_EDGE,
        _has_a_new_key,
        {
            ActivationState.ACTIVATED: _Action(
                "refuse",
                f"{_NO_DEVICE}; activation reactivate lets another device take its"
                " place",
            ),
            ActivationState.REACTIVATION_PENDING: _SEND_CALL,
            ActivationState.PENDING: _SEND_CALL,
            ActivationState.UNASSIGNED: _Action("refuse", _NO_DEVICE),
            None: _NOT_IN_VCO,
        },
    ),
}


def right_for(verb: ActivationVerb) -> Right:
    """What a token needs for *verb*."""
    return _VERB_RULES[verb].right


class ActivationsChanged(NamedTuple):
    """What a verb did, as the VCO shows it afterwards."""

    found: tuple[EdgeActivation, ...]
    """From the read after the calls, or the only one when nothing was sent."""
    failures: Mapping[str, str]
    """Why a call failed, by edge; none for a call whose effect the VCO shows."""
    refused: tuple[str, ...]
    """Why nothing was sent for any edge."""
    unsent: Mapping[str, str]
    """Why nothing was sent for an edge that needed no call, by edge."""


async def change_activations(  # noqa: PLR0913 (what is read, and what is done to it)
    client: VcoClientProtocol,
    target: Target,
    state: State,
    edges: Mapping[str, int],
    verb: ActivationVerb,
    *,
    now: datetime,
) -> ActivationsChanged:
    """Do *verb* to each of *edges*, or to none when one of them is refused.

    *edges* is as for `read_activations`. Raises ObserveError if a read fails; it names
    the edges that a call was sent for by then.
    """
    rules = _VERB_RULES[verb]
    enterprise_id = await checked_enterprise(target, client, Store(state))
    before = await _read_edges(client, enterprise_id, state, edges, now)
    actions = [(one, rules.actions[one.state]) for one in before]
    refused = tuple(
        f"{_label(one.name)}: {action.reason(one)}"
        for one, action in actions
        if action.does == "refuse"
    )
    if refused:
        return ActivationsChanged(tuple(before), {}, refused, {})
    unsent = {
        one.name: action.reason(one) for one, action in actions if action.does == "skip"
    }
    sent = [one.name for one in before if one.name not in unsent]
    if not sent:
        return ActivationsChanged(tuple(before), {}, (), unsent)
    failed: dict[str, str] = {}
    for name in sent:
        try:
            _ = await rules.send(client, edges[name], enterprise_id)
        except CALL_FAILURES as error:
            failed[name] = _failure_text(error)
    try:
        after = await _read_edges(client, enterprise_id, state, edges, now)
    except ObserveError as error:
        sent_edges_text = (
            f"activation {verb} was sent for {', '.join(map(_label, sent))}; run"
            " activation show for their state"
        )
        raise ObserveError(
            "\n".join([str(error), *failure_lines(failed), sent_edges_text])
        ) from error
    failures = {
        one.name: _DEVICE_ACTIVATED_FIRST
        if _device_activated_first(earlier, one)
        else failed.get(one.name, _NO_EFFECT)
        for earlier, one in zip(before, after, strict=True)
        if one.name not in unsent
        and not rules.has_effect(earlier, one)
        and (one.name in failed or one.state is not None)
    }
    return ActivationsChanged(tuple(after), failures, (), unsent)


def _failure_text(error: Exception) -> str:
    if isinstance(error, httpx2.RequestError):
        return told(connection_error(host_of(error.request.url), error))
    return told(error)


def failure_lines(failures: Mapping[str, str]) -> list[str]:
    """A line for each edge of *failures*, which has the reason by edge."""
    return [f"{_label(name)}: {why}" for name, why in failures.items()]


def _label(name: str) -> str:
    return ResourceKey("Edge", name).label


def activations_text(found: Sequence[EdgeActivation], unsent: Mapping[str, str]) -> str:
    """A line for each edge, which holds its key where a device can use it.

    *unsent* = why nothing was sent for an edge, by its name.
    """
    rows = [
        (
            _label(one.name),
            _state_text(one.state),
            "  ".join(filter(None, (_key_text(one), _unsent_text(one, unsent)))),
        )
        for one in found
    ]
    return f"{aligned(rows)}\n"


def _state_text(state: ActivationState | None) -> str:
    return "not in the VCO" if state is None else state.lower().replace("_", " ")


def _unsent_text(one: EdgeActivation, unsent: Mapping[str, str]) -> str:
    return f"nothing sent: {unsent[one.name]}" if one.name in unsent else ""


def _key_text(one: EdgeActivation) -> str:
    day = None if one.expires is None else one.expires.astimezone(UTC).date()
    if one.key is None:
        return "" if day is None else f"key expired on {day}; {_RENEW_HINT}"
    key = f"key {one.key.get_secret_value()}"
    return key if day is None else f"{key}  until {day}"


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
