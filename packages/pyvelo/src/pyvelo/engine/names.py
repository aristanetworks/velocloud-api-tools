import enum
import re
import uuid
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import ClassVar, Final, Literal, Protocol, cast, get_args, get_origin

from pyvelo.engine.annotations import Names
from pyvelo.engine.json import ABSENT, Absent, Json, copy_json, is_dict
from pyvelo.engine.schema import (
    AddressGroupIdentity,
    Field,
    HubIdentity,
    IdpsIdentity,
    MaliciousIpFilteringIdentity,
    Object,
    Scalar,
    SecurityServiceGroupIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
    UrlCategoryFilteringIdentity,
    UrlReputationFilteringIdentity,
)

NAME_ANNOTATIONS: Final = (Names,)
_NAMED_KINDS: Final[Mapping[type, str]] = MappingProxyType(
    {
        AddressGroupIdentity: "object_groups.address",
        ServiceGroupIdentity: "object_groups.port",
        SegmentIdentity: "segments",
        SecurityServiceGroupIdentity: "security_objects.service_group",
        IdpsIdentity: "security_objects.idps",
        UrlCategoryFilteringIdentity: "security_objects.url_category_filtering",
        UrlReputationFilteringIdentity: "security_objects.url_reputation_filtering",
        MaliciousIpFilteringIdentity: "security_objects.malicious_ip_filtering",
    }
)

_INTEGER = re.compile(r"\s*[+-]?[0-9]+(?:_[0-9]+)*(?:\.0*)?\s*")


class NameTable(Protocol):
    requires_load: ClassVar[bool]

    @property
    def loaded(self) -> bool: ...


class NameLookup(Protocol):
    def resolver_for[T](self, identity_type: type[T], /) -> NameTable | None: ...

    def lookup[T](self, key: type[T], name: str, /) -> T: ...

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T: ...

    def identities[T](self, identity_type: type[T], /) -> Collection[T]: ...


class NameNotFound(LookupError):  # noqa: N818 (named by its callers)
    identity: type
    text: str
    types: tuple[str, ...]

    def __init__(self, identity: type, text: str, types: tuple[str, ...] = ()) -> None:
        kind = f" of type {' or '.join(types)}" if types else ""
        super().__init__(f"no {identity.__name__}{kind} named {text!r}")
        self.identity = identity
        self.text = text
        self.types = types


class NameAmbiguous(LookupError):  # noqa: N818 (named by its callers)
    identity: type
    text: str

    def __init__(self, identity: type, text: str) -> None:
        super().__init__(f"more than one {identity.__name__} is named {text!r}")
        self.identity = identity
        self.text = text


class HubNotServed(LookupError):  # noqa: N818 (named by its callers)
    hub: str

    def __init__(self, hub: str) -> None:
        super().__init__(f"hub {hub!r} has no service in the segment")
        self.hub = hub


class NamesNotLoaded(LookupError):  # noqa: N818 (named by its callers)
    identity: type

    def __init__(self, identity: type) -> None:
        super().__init__(f"no {identity.__name__} names are loaded")
        self.identity = identity


type _State = Literal["absent", "unloaded", "ready"]


def _state(names: NameLookup, identity_type: type) -> _State:
    table = names.resolver_for(identity_type)
    if table is None:
        return "absent"
    return "unloaded" if table.requires_load and not table.loaded else "ready"


def names_of(field: Field | None) -> Names | None:
    return None if field is None else field.annotation(Names)


def named_kind(field: Field) -> str | None:
    """The enterprise object kind whose logical ID the field names, if one."""
    named = field.annotation(Names)
    if named is None or named.attribute != "logical_id":
        return None
    return _NAMED_KINDS.get(named.identity)


def _types(field: Field) -> tuple[object, ...]:
    return field.node.types if isinstance(field.node, Scalar) else ()


def _is_value_set(tp: object) -> bool:
    return get_origin(tp) is Literal or (
        isinstance(tp, type) and issubclass(tp, enum.Enum)
    )


def _members(tp: object) -> tuple[object, ...]:
    if get_origin(tp) is Literal:
        return get_args(tp)
    if isinstance(tp, type) and issubclass(tp, enum.Enum):
        return tuple(member.value for member in tp)
    return ()


def _uuid(text: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(text)
    except ValueError:
        return None


def _integer(text: str) -> int | None:
    if _INTEGER.fullmatch(text) is None:
        return None
    return int(text.strip().replace("_", "").partition(".")[0])


def _holds_text(tp: object, text: str) -> bool:
    if tp is int:
        return _integer(text) is not None
    if tp is uuid.UUID:
        return _uuid(text) is not None
    return text in _members(tp)


def is_name(field: Field, text: str) -> bool:
    names = names_of(field)
    types = _types(field)
    return (
        names is not None
        and names.attribute is not None
        and bool(types)
        and str not in types
        and not any(_holds_text(tp, text) for tp in types)
    )


def id_text(field: Field, value: Json) -> Json:
    """*value* as lower-case UUID text where *field* names an object by its UUID."""
    found = names_of(field)
    if found is None or found.attribute is None or not isinstance(value, str):
        return value
    parsed = _uuid(value) if uuid.UUID in _types(field) else None
    return value if parsed is None else str(parsed)


def _json(value: object) -> Json:
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, enum.Enum):
        return _json(value.value)
    if value is None or isinstance(value, bool | int | float | str):
        return value
    raise TypeError(f"{type(value).__name__} is not an ID")


def _attribute(identity: object, attribute: str) -> Json:
    found: object = getattr(identity, attribute)
    return _json(found)


def _lookup(identity_type: type, text: str, names: NameLookup) -> object:
    try:
        return names.lookup(identity_type, text)
    except LookupError as error:
        raise NameNotFound(identity_type, text) from error


def resolve_text(
    field: Field, text: str, names: NameLookup | None, types: tuple[str, ...] = ()
) -> Json:
    found = names_of(field)
    if found is None or found.attribute is None or not is_name(field, text):
        raise ValueError(f"{text!r} is not a name at {field.wire}")
    if names is None or _state(names, found.identity) != "ready":
        raise NamesNotLoaded(found.identity)
    if types:
        try:
            typed = service_named(names, found.identity, text, types)
        except LookupError:
            typed = None
        if typed is not None:
            return _attribute(typed, found.attribute)
    return _attribute(_lookup(found.identity, text, names), found.attribute)


def name_of(field: Field, value: Json, names: NameLookup | None) -> str | None:
    """The name that reads back to *value* at *field*, or None if none does."""
    found = names_of(field)
    if (
        found is None
        or found.attribute is None
        or names is None
        or _state(names, found.identity) != "ready"
    ):
        return None
    held = _id_value(field, value)
    attribute = found.attribute
    if held is None:
        return None

    def read(identity: object) -> object:
        read_value: object = getattr(identity, attribute)
        return read_value

    try:
        identity = names.lookup_by(found.identity, read, held)
        text: object = getattr(identity, "name", None)
        if not isinstance(text, str) or not is_name(field, text):
            return None
        back = resolve_text(field, text, names)
    except LookupError:
        return None
    return text if back == _json(held) else None


def canonical_key(field: Field, text: str, names: NameLookup | None) -> str | None:
    found = names_of(field)
    if found is None or found.attribute is not None or names is None:
        return None
    fold = text.casefold()
    try:
        identities = list(names.identities(found.identity))
    except LookupError as error:
        raise NamesNotLoaded(found.identity) from error
    matching: list[str] = []
    for identity in identities:
        name: object = getattr(identity, "name", None)
        if isinstance(name, str) and name.casefold() == fold:
            matching.append(name)
    if text in matching:
        return text
    return matching[0] if matching else None


def _int_id(given: Json) -> int | None:
    if isinstance(given, bool):
        return None
    if isinstance(given, int):
        return given
    if isinstance(given, float) and given.is_integer():
        return int(given)
    return _integer(given) if isinstance(given, str) else None


def _id_value(field: Field, given: Json) -> object | None:
    types = [tp for tp in _types(field) if _members(tp) != ("",)]
    if len(types) != 1 or _is_value_set(types[0]):
        return None
    tp = types[0]
    if tp is int:
        return _int_id(given)
    if tp is uuid.UUID:
        return _uuid(given) if isinstance(given, str) else None
    return given if tp is str and isinstance(given, str) else None


def _by_id(
    siblings: list[tuple[Field, str]],
    item: dict[str, Json],
    identity_type: type,
    names: NameLookup,
) -> object | None:
    for field, attribute in siblings:
        key = field.held_key(item)
        if key is None or item[key] is None:
            continue
        value = _id_value(field, item[key])
        if value is None:
            continue
        state = _state(names, identity_type)
        if state == "absent":
            return None
        if state == "unloaded":
            raise NamesNotLoaded(identity_type)

        def read(identity: object, attribute: str = attribute) -> object:
            found: object = getattr(identity, attribute)
            return found

        try:
            return names.lookup_by(identity_type, read, value)
        except LookupError as error:
            raise NameNotFound(identity_type, str(item[key])) from error
    return None


def _fill(
    obj: Object,
    name_field: Field,
    identity_type: type,
    item: dict[str, Json],
    names: NameLookup,
) -> object | None:
    siblings = [
        (field, found.attribute)
        for field in obj.fields
        if (found := names_of(field)) is not None
        and found.identity is identity_type
        and found.attribute is not None
    ]
    missing = [(f, a) for f, a in siblings if f.held_key(item) is None]
    name_key = name_field.held_key(item)
    identity: object
    if name_key is not None:
        name = item[name_key]
        state = _state(names, identity_type)
        if not isinstance(name, str) or not missing or state == "absent":
            return None
        if state == "unloaded":
            raise NamesNotLoaded(identity_type)
        try:
            identity = names.lookup(identity_type, name)
        except LookupError:
            return None
    else:
        found = _by_id(siblings, item, identity_type, names)
        if found is None:
            return None
        identity = found
        given_name: object = getattr(identity, "name", None)
        if isinstance(given_name, str):
            item[name_field.wire] = given_name
    for field, attribute in missing:
        item[field.wire] = _attribute(identity, attribute)
    return identity


def is_named_attribute(named: Field) -> bool:
    """Whether *named* holds an attribute of the record its object names."""
    found = names_of(named)
    return found is not None and found.attribute is not None


def named_attribute(
    obj: Object, named: Field, item: dict[str, Json], names: NameLookup | None
) -> Json | Absent:
    """*named*'s value from the record *item*'s stated ids, else its name, picks."""
    found = names_of(named)
    if names is None or found is None or found.attribute is None:
        return ABSENT
    siblings = [
        (field, given.attribute)
        for field in obj.fields
        if field is not named
        and (given := names_of(field)) is not None
        and given.identity is found.identity
    ]
    try:
        identity = _by_id(
            [(f, a) for f, a in siblings if a is not None], item, found.identity, names
        )
        if identity is None:
            name_field = next((f for f, a in siblings if a is None), None)
            name = None if name_field is None else name_field.held_value(item)
            if not isinstance(name, str) or _state(names, found.identity) != "ready":
                return ABSENT
            identity = names.lookup(found.identity, name)
    except LookupError:
        return ABSENT
    return _attribute(identity, found.attribute)


def fill_named(
    obj: Object,
    item: dict[str, Json],
    names: NameLookup | None,
    *,
    record: bool = False,
) -> dict[str, Json]:
    filled = copy_json(item)
    if names is None:
        return filled
    for field in obj.fields:
        found = names_of(field)
        if found is not None and found.attribute is None:
            identity = _fill(obj, field, found.identity, filled, names)
            canonical: object = getattr(identity, "name", None)
            given = field.held_key(filled)
            if record and given is not None and isinstance(canonical, str):
                filled[given] = canonical
        key = field.held_key(filled)
        if key is not None and isinstance(field.node, Object):
            inner = filled[key]
            if is_dict(inner):
                filled[key] = fill_named(field.node, inner, names, record=True)
    return filled


def is_loaded(names: NameLookup | None, identity_type: type) -> bool:
    return names is not None and _state(names, identity_type) == "ready"


def record_of(names: NameLookup, identity_type: type, name: str) -> object | None:
    """The record a name finds, or None if it finds none."""
    try:
        return names.lookup(identity_type, name)
    except LookupError:
        return None


def loaded(
    names: NameLookup, identity_type: type, *, tolerate_absent: bool = False
) -> None:
    state = _state(names, identity_type)
    if state == "unloaded" or (state == "absent" and not tolerate_absent):
        raise NamesNotLoaded(identity_type)


def _named_among(identity: type, found: list[object], text: str) -> object | None:
    for same in (
        lambda name: name == text,
        lambda name: name.casefold() == text.casefold(),
    ):
        hits = [
            i
            for i in found
            if isinstance(n := getattr(i, "name", None), str) and same(n)
        ]
        if len(hits) > 1:
            raise NameAmbiguous(identity, text)
        if hits:
            return hits[0]
    return None


def service_named(
    names: NameLookup, identity: type, text: str, types: tuple[str, ...]
) -> object:
    loaded(names, identity)
    found = [
        i for i in names.identities(identity) if getattr(i, "type_", None) in types
    ]
    hit = _named_among(identity, found, text)
    if hit is None:
        hit = next(
            (
                i
                for i in found
                if str(getattr(i, "logical_id", "")).lower() == text.lower()
            ),
            None,
        )
    if hit is None:
        raise NameNotFound(identity, text, types)
    return hit


def hub_entries(
    obj: Object,
    names: NameLookup,
    texts: Sequence[str],
    service: Callable[[str], str | None],
) -> list[Json]:
    loaded(names, HubIdentity)
    entries: list[Json] = []
    for text in texts:
        entry = fill_named(obj, {"name": text}, names, record=True)
        hub = entry.get("edgeLogicalId")
        if not isinstance(hub, str):
            raise NameNotFound(HubIdentity, text)
        logical_id = service(hub)
        if logical_id is None:
            raise HubNotServed(str(entry["name"]))
        entries.append({**entry, "logicalId": logical_id})
    return entries


@dataclass(frozen=True, slots=True)
class Loaded:
    """A name table with nothing left to load."""

    requires_load: ClassVar[bool] = False
    loaded: bool = True


def logical_text(identity: object) -> str:
    """The logical ID of *identity*, as lower-case text."""
    return str(getattr(identity, "logical_id", "")).lower()


class NameOverlay:
    """*base* with *added* identities found first, and *moved* ones' old names gone."""

    def __init__(
        self,
        base: NameLookup | None,
        added: Mapping[type, tuple[object, ...]],
        moved: frozenset[str],
    ) -> None:
        self._base: NameLookup | None = base
        self._added: Mapping[type, tuple[object, ...]] = added
        self._moved: frozenset[str] = moved

    def _held(self) -> NameLookup:
        if self._base is None:
            raise LookupError("no names are loaded")
        return self._base

    def _kept[T](self, key: type[T], name: str, found: T) -> T:
        if self._moved and logical_text(found) in self._moved:
            raise NameNotFound(key, name)
        return found

    def resolver_for[T](self, identity_type: type[T], /) -> NameTable | None:
        base = self._base
        found = None if base is None else base.resolver_for(identity_type)
        if found is None and identity_type in self._added:
            return Loaded()
        return found

    def _added_named[T](self, key: type[T], same: Callable[[str], bool]) -> T | None:
        for identity in self._added.get(key, ()):
            held: object = getattr(identity, "name", None)
            if isinstance(held, str) and same(held):
                return cast("T", identity)
        return None

    def lookup[T](self, key: type[T], name: str, /) -> T:
        exact = self._added_named(key, lambda held: held == name)
        if exact is not None:
            return exact
        try:
            found = self._kept(key, name, self._held().lookup(key, name))
        except LookupError:
            folded = self._added_named(
                key, lambda held: held.casefold() == name.casefold()
            )
            if folded is None:
                raise
            return folded
        if getattr(found, "name", None) == name:
            return found
        folded = self._added_named(key, lambda held: held.casefold() == name.casefold())
        return found if folded is None else folded

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        for identity in self._added.get(identity_type, ()):
            if accessor(cast("T", identity)) == value:
                return cast("T", identity)
        return self._held().lookup_by(identity_type, accessor, value)

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        added = cast("tuple[T, ...]", self._added.get(identity_type, ()))
        try:
            held = list(self._held().identities(identity_type))
        except LookupError:
            if not added:
                raise
            held = []
        return [*added, *(i for i in held if logical_text(i) not in self._moved)]
