"""Stream cursors: where a poll of the VCO stopped, saved as text to poll again.

- plain form: the cursor as readable JSON, for people, logs and storage.
- compact form: the same fields packed into a short URL-safe string, for tool calls
  and message buses where size matters.
"""

import base64
import hashlib
import json
import zlib
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta
from enum import Enum, auto
from functools import cached_property
from typing import (
    Annotated,
    ClassVar,
    Final,
    Literal,
    NamedTuple,
    Self,
    get_args,
    override,
)
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    FieldSerializationInfo,
    JsonValue,
    StrictInt,
    TypeAdapter,
    ValidationInfo,
    field_serializer,
    field_validator,
    model_validator,
)

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client._event_pages import PollScope
from pyvelo.client.enums.event import EventType
from pyvelo.client.exceptions import StreamCursorError
from pyvelo.client.schemas.event import EventTypeInput, event_type_set
from pyvelo.core import DAY, HOUR, SECOND, as_utc, ceil_to, utc_now
from pyvelo.core.filters import Filter

type StreamKind = Literal["events"]

_VERSION: Final = 1
SHORTEST_WINDOW: Final = timedelta(minutes=1)
LONGEST_WINDOW: Final = DAY
_FINGERPRINT_CHARS: Final = 32
_CHECK_BYTES: Final = 12
_UUID_CHARS: Final = 22
_MAX_BODY: Final = 4 * 1024 * 1024
_SECOND_FORMAT: Final = "%Y-%m-%dT%H:%M:%SZ"
_DEFAULT_PORT: Final = ":443"
_FILTER: Final = TypeAdapter[Filter](Filter)
_JSON_OBJECT: Final = TypeAdapter[dict[str, JsonValue]](dict[str, JsonValue])
_SEEN_WIRE: Final = TypeAdapter[dict[str, list[str]]](dict[str, list[str]])
_KINDS: Final = get_args(StreamKind.__value__)
_NOT_COMPACT: Final = (
    "not a compact stream cursor: pass it exactly as to_compact wrote it"
)
_NOT_JSON: Final = "not a stream cursor in JSON: pass it as to_json wrote it"


def vco_fingerprint(host: str) -> str:
    """A fingerprint of the VCO at *host*: a hash that does not show the host."""
    name = host.strip().lower().removesuffix(_DEFAULT_PORT).rstrip(".")
    digest = hashlib.sha256(f"pyvelo VCO {name}".encode()).hexdigest()
    return digest[:_FINGERPRINT_CHARS]


def _utc_second(when: datetime) -> datetime:
    moment = as_utc(when)
    if moment.microsecond:
        raise ValueError(f"a cursor time is a whole second, got {when!r}")
    return moment


def _whole_seconds(span: timedelta) -> timedelta:
    if span % SECOND:
        raise ValueError(f"a cursor window is whole seconds, got {span!r}")
    return span


type _Second = Annotated[datetime, AfterValidator(_utc_second)]
type _Window = Annotated[
    timedelta,
    Field(ge=SHORTEST_WINDOW, le=LONGEST_WINDOW),
    AfterValidator(_whole_seconds),
]
type _CursorEventTypes = (
    tuple[Annotated[EventType | str, Field(union_mode="left_to_right")], ...] | None
)


class _SeenIds(Enum):
    """How a saved cursor writes the IDs of the events it has seen."""

    UUID_TEXT = auto()
    SHORT = auto()


class SeenEvent(NamedTuple):
    """An event a poll returned: its ``logicalId`` and the second it was recorded."""

    logical_id: UUID
    created: _Second


def _ordered_seen(events: Iterable[SeenEvent]) -> tuple[SeenEvent, ...]:
    """One receipt time per logical ID, in stable receipt order."""
    unique: dict[UUID, SeenEvent] = {}
    for event in events:
        if unique.setdefault(event.logical_id, event) != event:
            raise ValueError("conflicting receipt times for a seen event")
    return tuple(
        sorted(unique.values(), key=lambda event: (event.created, event.logical_id))
    )


def _encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _decoded(text: str) -> bytes:
    return base64.b64decode(
        text + "=" * (-len(text) % 4), altchars=b"-_", validate=True
    )


def _check(packed: bytes) -> bytes:
    return hashlib.sha256(packed).digest()[:_CHECK_BYTES]


def _sealed(body: bytes) -> str:
    """The compact form of the JSON *body*: compressed, encoded, with check digits."""
    packed = zlib.compress(body, level=9)
    return f"{_encoded(packed)}.{_encoded(_check(packed))}"


def _opened(compact: str) -> bytes:
    """The JSON body of *compact*; refuses one that was changed or is malformed."""
    payload, dot, check = compact.partition(".")
    if not dot:
        raise StreamCursorError(_NOT_COMPACT)
    try:
        packed, digest = _decoded(payload), _decoded(check)
    except ValueError as error:
        raise StreamCursorError(_NOT_COMPACT) from error
    if digest != _check(packed):
        raise StreamCursorError(
            "the compact stream cursor was changed or cut short: pass it exactly as "
            "to_compact wrote it"
        )
    unpacker = zlib.decompressobj()
    try:
        body = unpacker.decompress(packed, _MAX_BODY)
    except zlib.error as error:
        raise StreamCursorError(_NOT_COMPACT) from error
    if unpacker.unconsumed_tail or not unpacker.eof:
        raise StreamCursorError(_NOT_COMPACT)
    return body


def _short_uuid(text: str) -> UUID:
    if len(text) != _UUID_CHARS:
        raise ValueError(f"a seen event ID is {_UUID_CHARS} characters, got {text!r}")
    return UUID(bytes=_decoded(text))


class StreamCursor(BaseModel):
    """Where a poll stopped: what it polls, on which VCO, and how far it has read.

    ``to_json`` writes it as readable JSON and ``to_compact`` as a short URL-safe
    string; ``from_json`` and ``from_compact`` rebuild it in any process, for a
    client of the same VCO. Start one with ``StreamCursor.events``.
    """

    model_config: ClassVar[ConfigDict] = ConfigDict(
        serialize_by_alias=True,
        frozen=True,
        extra="forbid",
        use_attribute_docstrings=True,
    )

    kind: StreamKind = "events"
    """What the cursor polls."""
    vco: Annotated[str, Field(pattern=f"^[0-9a-f]{{{_FINGERPRINT_CHARS}}}$")]
    """The fingerprint of the VCO the cursor polls, as ``vco_fingerprint`` gives it."""
    enterprise_id: Annotated[StrictInt, Field(gt=0)] | None = None
    """The enterprise polled; None with an API token scoped to one enterprise."""
    event_types: _CursorEventTypes = None
    """The event types polled; None for every type."""
    filter_json: bytes | None = Field(default=None, alias="filters", repr=False)
    """Immutable filter snapshot. The cursor wire format still holds a filter tree."""
    through: _Second
    """Events recorded before this second were read or reported as a gap.

    Later polls read on from ``last_id``."""
    last_id: Annotated[StrictInt, Field(ge=0)] | None = None
    """The highest event ID a poll has read, 0 when none; None before the first poll."""
    repair_through: _Second
    """Every event the VCO recorded before this second was returned or in a gap."""
    seen: tuple[SeenEvent, ...] = ()
    """Events already returned that a later poll could meet again, oldest first."""
    window: _Window = HOUR
    """How much received time a poll reads in one step; polls adjust it."""

    @field_validator("filter_json", mode="before", json_schema_input_type=Filter | None)
    @classmethod
    def _freeze_filter(cls, value: object) -> bytes | None:
        if value is None:
            return None
        tree = (
            _FILTER.validate_json(value)
            if isinstance(value, bytes)
            else _FILTER.validate_python(value)
        )
        return _FILTER.dump_json(tree)

    @property
    def filters(self) -> Filter | None:
        """A fresh copy of the cursor's filter tree, including its list values."""
        return (
            None
            if self.filter_json is None
            else _FILTER.validate_json(self.filter_json)
        )

    @field_serializer("filter_json")
    def _dump_filter(self, _value: bytes | None) -> Filter | None:
        return self.filters

    @cached_property
    def _scope(self) -> PollScope:
        return PollScope.of(self.event_types, self.filters)

    @property
    def poll_scope(self) -> PollScope:
        """The scope checked at construction and reused when polling."""
        return self._scope

    @field_validator("seen", mode="before")
    @classmethod
    def _expand_seen(cls, value: object, info: ValidationInfo) -> object:
        if not isinstance(value, Mapping):
            return value
        groups = _SEEN_WIRE.validate_python(value)
        read = _short_uuid if info.context is _SeenIds.SHORT else UUID
        return [
            (read(text), created) for created, texts in groups.items() for text in texts
        ]

    @field_validator("seen")
    @classmethod
    def _order_seen(cls, seen: tuple[SeenEvent, ...]) -> tuple[SeenEvent, ...]:
        return _ordered_seen(seen)

    @field_serializer("seen", when_used="json")
    def _group_seen(
        self, seen: tuple[SeenEvent, ...], info: FieldSerializationInfo
    ) -> dict[str, list[str]]:
        short = info.context is _SeenIds.SHORT
        groups: dict[str, list[str]] = {}
        for event in seen:
            second = event.created.strftime(_SECOND_FORMAT)
            groups.setdefault(second, []).append(
                _encoded(event.logical_id.bytes) if short else str(event.logical_id)
            )
        return groups

    @model_validator(mode="after")
    def _check_cursor(self) -> Self:
        if self.repair_through > self.through:
            raise ValueError(
                f"a cursor is complete only up to where it has read, got "
                f"{self.repair_through} after {self.through}"
            )
        if any(event.created < self.repair_through for event in self.seen):
            raise ValueError(
                "a cursor's seen events were recorded at or after repair_through"
            )
        _ = self.poll_scope
        return self

    @override
    def __hash__(self) -> int:
        return hash(self.to_json())

    @classmethod
    def events(
        cls,
        client: VcoClientBaseProtocol,
        enterprise_id: int | None = None,
        *,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
    ) -> Self:
        """A cursor whose first poll on *client*'s VCO returns events from *start*.

        *start* defaults to now; the cursor polls only *client*'s VCO.
        *enterprise_id* is None with an API token scoped to one enterprise.
        *event_types* and *filters* scope the poll as they scope ``collect_events``,
        and a scope that read refuses is refused here.
        """
        first = ceil_to(as_utc(utc_now() if start is None else start), SECOND)
        return cls(
            vco=client.vco_fingerprint,
            enterprise_id=enterprise_id,
            event_types=None if event_types is None else event_type_set(event_types),
            filters=None if filters is None else _FILTER.dump_json(filters),
            through=first,
            repair_through=first,
        )

    def advance(
        self,
        *,
        through: datetime,
        last_id: int | None,
        repair_through: datetime,
        seen: tuple[SeenEvent, ...],
        window: timedelta,
    ) -> Self:
        """Validate the next polling position without changing the stream scope."""
        return type(self)(
            kind=self.kind,
            vco=self.vco,
            enterprise_id=self.enterprise_id,
            event_types=self.event_types,
            filters=self.filter_json,
            through=through,
            last_id=last_id,
            repair_through=repair_through,
            seen=seen,
            window=window,
        )

    @override
    def __str__(self) -> str:
        return self.to_json()

    def to_json(self) -> str:
        """The cursor as readable JSON, for people, logs and storage.

        ``StreamCursor.from_json`` reads it back. It is also the cursor's ``str()``.
        """
        return json.dumps(self._payload(_SeenIds.UUID_TEXT))

    @classmethod
    def from_json(cls, text: str) -> Self:
        """The cursor in the JSON *text*; refuses unknown or malformed text."""
        try:
            data = _JSON_OBJECT.validate_json(text)
        except ValueError as error:
            raise StreamCursorError(_NOT_JSON) from error
        return cls._loaded(data, _SeenIds.UUID_TEXT)

    def to_compact(self) -> str:
        """The cursor as a short URL-safe string, for tool calls and message buses.

        ``StreamCursor.from_compact`` reads it back. It holds what ``to_json`` holds,
        packed, with check digits that refuse a changed or shortened copy.
        """
        payload = self._payload(_SeenIds.SHORT)
        return _sealed(json.dumps(payload, separators=(",", ":")).encode())

    @classmethod
    def from_compact(cls, compact: str) -> Self:
        """The cursor *compact* holds; refuses a changed, unknown or malformed one."""
        try:
            data = _JSON_OBJECT.validate_json(_opened(compact))
        except ValueError as error:
            raise StreamCursorError(_NOT_COMPACT) from error
        return cls._loaded(data, _SeenIds.SHORT)

    def _payload(self, ids: _SeenIds) -> dict[str, JsonValue]:
        dumped: dict[str, JsonValue] = self.model_dump(
            mode="json", exclude_none=True, context=ids
        )
        return {"version": _VERSION, **dumped}

    @classmethod
    def _loaded(cls, data: dict[str, JsonValue], ids: _SeenIds) -> Self:
        version = data.pop("version", None)
        if type(version) is not int or version != _VERSION:
            raise StreamCursorError(
                f"stream cursor format {version!r} is not one this pyvelo "
                f"reads ({_VERSION}): start a new cursor"
            )
        if data.get("kind") not in _KINDS:
            raise StreamCursorError(
                f"stream cursor kind {data.get('kind')!r} is not one this pyvelo "
                f"polls ({', '.join(_KINDS)})"
            )
        try:
            return cls.model_validate(data, context=ids)
        except ValueError as error:
            raise StreamCursorError(
                f"the stream cursor holds a cursor pyvelo cannot use: {error}"
            ) from error

    @classmethod
    def resume(
        cls, client: VcoClientBaseProtocol, token: str, enterprise_id: int | None
    ) -> Self:
        """Accept a saved checkpoint in either format, only in its original scope."""
        cursor = (
            cls.from_json(token)
            if token.lstrip().startswith("{")
            else cls.from_compact(token)
        )
        cursor.check_vco(client)
        if enterprise_id is not None and cursor.enterprise_id != enterprise_id:
            raise StreamCursorError("this checkpoint belongs to another enterprise")
        return cursor

    def check_vco(self, client: VcoClientBaseProtocol) -> None:
        """Refuse *client* when its VCO is not the one this cursor polls."""
        if client.vco_fingerprint != self.vco:
            raise StreamCursorError(
                "this stream cursor polls another VCO: poll it with a client of the "
                "VCO it was made for, or start a new cursor"
            )
