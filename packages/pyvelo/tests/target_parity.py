import json
import os
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path as FilePath
from typing import TYPE_CHECKING, ClassVar, Literal, cast

from pyvelo.client.exceptions import DetachedObjectError, UnboundError
from pyvelo.core import PatchError, VcoModel
from pyvelo.core.base import IdentityResolver
from pyvelo.core.fields import ConfigContext
from pyvelo.engine.annotations import NewItemId, RefRow
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set, diff
from pyvelo.engine.document import Context, DocumentError, Reading, read_document
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.names import NameTable
from pyvelo.engine.normalize import MODULE_RULES
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    SchemaError,
    Tuple,
    Union,
    schema_of,
)
from pyvelo.engine.text import KeyScalar, key_text

from tests.engine.strategies import (  # pyright: ignore[reportImplicitRelativeImport]
    fields_at,
    flat,
)

if TYPE_CHECKING:
    from pydantic import BaseModel
    from pyvelo.core.owned import Binding

type Category = Literal[
    "missing_name_creates",
    "delete_of_nothing_is_a_note",
    "empty_object_stays_inherited",
    "server_owned_refused",
    "unknown_name_creates",
    "fixed_list_unchecked",
    "flag_contradicts",
    "flag_stated",
    "ref_row_unowned",
    "model_rewrites",
    "selector_syntax_over_key",
    "key_typed_by_field",
    "null_sets_null",
    "profile_flag_kept",
    "unresolved",
]
type Kind = Literal["same", "both_refused", "listed", "differs", "skipped"]

CATEGORIES: tuple[Category, ...] = (
    "missing_name_creates",
    "delete_of_nothing_is_a_note",
    "empty_object_stays_inherited",
    "server_owned_refused",
    "unknown_name_creates",
    "fixed_list_unchecked",
    "flag_contradicts",
    "flag_stated",
    "ref_row_unowned",
    "model_rewrites",
    "selector_syntax_over_key",
    "key_typed_by_field",
    "null_sets_null",
    "profile_flag_kept",
    "unresolved",
)

GOLDEN = FilePath(__file__).parent / "engine" / "golden" / "target_parity.txt"
NEW_ID = "<new>"


@dataclass(frozen=True, slots=True)
class Outcome:
    kind: Kind
    category: Category | None
    where: str


type Refusal = DocumentError | LookupError


def _children(place: Place, value: Json) -> Iterator[tuple[str | int, Place]]:
    chosen = variant(place, value)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        yield from object_children(chosen, value)
    elif isinstance(node, List) and is_list(value):
        for index in range(len(value)):
            yield index, item_place(chosen, AtStep(index))
    elif isinstance(node, Tuple) and is_list(value):
        for index in range(min(len(value), len(node.items))):
            yield index, tuple_place(chosen, index)
    elif isinstance(node, Map) and is_dict(value):
        for key in value:
            yield key, entry_place(chosen, key)


def _is_new_id(place: Place) -> bool:
    return place.field is not None and place.field.annotation(NewItemId) is not None


def _child(value: Json, key: str | int) -> Json:
    if is_dict(value):
        return value[cast("str", key)]
    return cast("list[Json]", value)[cast("int", key)]


def _ids(place: Place, value: Json) -> Iterator[Json]:
    for key, child in _children(place, value):
        below = _child(value, key)
        if _is_new_id(child) and isinstance(below, str | int):
            yield below
        yield from _ids(child, below)


def _blank(place: Place, value: Json, known: frozenset[Json]) -> Json:
    if not is_dict(value) and not is_list(value):
        return value
    out: dict[str, Json] | list[Json] = dict(value) if is_dict(value) else list(value)
    for key, child in _children(place, value):
        below = _child(value, key)
        if _is_new_id(child) and isinstance(below, str | int) and below not in known:
            blanked: Json = NEW_ID
        else:
            blanked = _blank(child, below, known)
        if isinstance(out, dict):
            out[cast("str", key)] = blanked
        else:
            out[cast("int", key)] = blanked
    return out


def blank_new_ids(root: Object, before: Json, value: Json) -> Json:
    known = frozenset(_ids(root_place(root), before))
    return _blank(root_place(root), value, known)


def wire_path(path: Path) -> str:
    parts: list[str] = []
    for step in path.steps:
        if isinstance(step, FieldStep):
            parts.append(f".{step.wire}")
        elif isinstance(step, ItemStep | AtStep):
            parts.append("[]")
        else:
            parts.append("{}")
    return "".join(parts) or "."


def _empty_object_keys(patch: object) -> set[str]:
    found: set[str] = set()
    if isinstance(patch, Mapping):
        for key, value in cast("Mapping[object, object]", patch).items():
            if isinstance(value, Mapping) and not value and isinstance(key, str):
                found.add(_folded(key))
            found |= _empty_object_keys(value)
    elif isinstance(patch, list | tuple):
        for value in cast("list[object] | tuple[object, ...]", patch):
            found |= _empty_object_keys(value)
    return found


def _folded(name: str) -> str:
    return name.replace("_", "").casefold()


def _fields(path: Path) -> set[str]:
    return {_folded(step.wire) for step in path.steps if isinstance(step, FieldStep)}


_FLAG = "override"
_REF = "ref"
_NEW_REFUSALS: dict[str, Category] = {
    "server_owned": "server_owned_refused",
    "flag_contradicts": "flag_contradicts",
}


def _old_kind(old: Json | BaseException) -> str | None:
    if isinstance(old, PatchError):
        return old.kind
    return None


def _ends_at_flag(old: BaseException) -> bool:
    return str(cast("PatchError", old).path).rsplit(".", 1)[-1] == _FLAG


_OLD_REFUSALS: dict[str, Category] = {
    "fixed_list": "fixed_list_unchecked",
    "several_items": "key_typed_by_field",
}


def _old_refused(old: BaseException, new: Reading) -> Category | None:
    kind = _old_kind(old)
    if kind in _OLD_REFUSALS:
        return _OLD_REFUSALS[kind]
    if _old_kind(old) == "invalid_value" and _ends_at_flag(old):
        return "flag_stated"
    if _old_kind(old) == "no_item":
        if any(note.rule == "nothing_to_delete" for note in new.notes):
            return "delete_of_nothing_is_a_note"
        return "missing_name_creates"
    if isinstance(old, LookupError):
        return "unknown_name_creates"
    return None


_SYNTAX = re.compile(r"#[0-9]+|\+.*")


def _patch_keys(patch: object) -> set[str]:
    found: set[str] = set()
    if isinstance(patch, Mapping):
        for key, value in cast("Mapping[object, object]", patch).items():
            if isinstance(key, str):
                found.add(key)
            found |= _patch_keys(value)
    elif isinstance(patch, list | tuple):
        for value in cast("list[object] | tuple[object, ...]", patch):
            found |= _patch_keys(value)
    return found


def _texts(value: Json) -> set[str]:
    if isinstance(value, str):
        return {value}
    if is_dict(value):
        return {t for v in value.values() for t in _texts(v)}
    if is_list(value):
        return {t for v in value for t in _texts(v)}
    return set()


def _syntax_names_an_item(patch: object, before: Json) -> bool:
    syntax = {k for k in _patch_keys(patch) if _SYNTAX.fullmatch(k)}
    return bool(syntax & _texts(before))


def _sets(edits: tuple[Edit, ...]) -> list[Set]:
    return [edit for edit in edits if isinstance(edit, Set)]


def _null_kept(edits: tuple[Edit, ...]) -> bool:
    sets = _sets(edits)
    return len(sets) == len(edits) > 0 and all(
        isinstance(e.before, Absent) and e.after is None for e in sets
    )


def _profile_flag_kept(edits: tuple[Edit, ...], layer: Layer | None) -> bool:
    sets = _sets(edits)
    return (
        layer == "profile"
        and len(sets) == len(edits) > 0
        and all(
            isinstance(e.before, Absent)
            and e.path.steps
            and e.path.steps[-1] == FieldStep(_FLAG)
            for e in sets
        )
    )


def _value_change(
    patch: object, before: Json, edits: tuple[Edit, ...], layer: Layer | None
) -> Category | None:
    if _null_kept(edits):
        return "null_sets_null"
    if _profile_flag_kept(edits, layer):
        return "profile_flag_kept"
    if _syntax_names_an_item(patch, before):
        return "selector_syntax_over_key"
    return None


def _left_inherited(patch: object, edits: tuple[Edit, ...]) -> bool:
    empty = _empty_object_keys(patch)
    return bool(edits) and all(
        not isinstance(edit, Add | Remove | Move) and _fields(edit.path) & empty
        for edit in edits
    )


def classify(  # noqa: PLR0913 (both outcomes, the patch, its edits and where it ran)
    old: Json | BaseException,
    new: Reading | Refusal,
    patch: object,
    edits: tuple[Edit, ...],
    layer: Layer | None,
    *,
    root: Object | None = None,
    before: Json = None,
) -> Category | None:
    if isinstance(new, Reading) and isinstance(old, BaseException):
        return _old_refused(old, new)
    if isinstance(new, DocumentError) and not isinstance(old, BaseException):
        syntax = _syntax_names_an_item(patch, before)
        return "selector_syntax_over_key" if syntax else _NEW_REFUSALS.get(new.rule)
    if not isinstance(new, Reading) or isinstance(old, BaseException):
        return None
    if layer == "edge" and _left_inherited(patch, edits):
        return "empty_object_stays_inherited"
    if root is not None and _all_ref_rows(root, edits):
        return "ref_row_unowned"
    return _value_change(patch, before, edits, layer)


def _row_only(field: Field) -> bool:
    row = field.annotation(RefRow)
    return row is not None and row.row_only


def _at_ref_row(root: Object, path: Path) -> bool:
    if any(_row_only(field) for field in fields_at(root, path)):
        return True
    last = path.steps[-1] if path.steps else None
    if not isinstance(last, FieldStep) or last.wire != _REF:
        return False
    parent = Path(path.steps[:-1])
    holders: list[Node] = (
        [f.node for f in fields_at(root, parent)] if parent.steps else [root]
    )
    return any(
        isinstance(node, Object) and any(_row_only(f) for f in node.fields)
        for node in flat(holders)
    )


def _all_ref_rows(root: Object, edits: tuple[Edit, ...]) -> bool:
    return bool(edits) and all(_at_ref_row(root, edit.path) for edit in edits)


def _refusal_text(error: BaseException) -> str:
    if isinstance(error, DocumentError):
        return f"{error.rule} at {wire_path(error.path)}"
    kind = _old_kind(error)
    return kind if kind is not None else type(error).__name__


def _reading(
    root: Object, patch: object, before: Json, ctx: Context
) -> Reading | Refusal | Outcome:
    try:
        document = cast("Json", as_json(patch))
    except NoJsonFormError:
        return Outcome("skipped", None, "no JSON form")
    try:
        return read_document(root, document, before, ctx=ctx)
    except SchemaError:
        return Outcome("skipped", None, root.cls.__name__)
    except (DocumentError, LookupError) as error:
        return error
    except Exception as error:  # noqa: BLE001 (an engine crash is a difference, not a test failure here)
        return Outcome("differs", None, f"engine raised {type(error).__name__}")


_UNRESOLVED: frozenset[tuple[str, str]] = frozenset(
    (
        ("DeviceSegment", ".css.sites"),
        ("DeviceSettingsData", ".models{}.routedInterfaces[].description"),
        ("DeviceSettingsData", ".ntp"),
        ("DeviceSettingsData", ".routedInterfaces[].gponSettings"),
        ("DeviceSettingsData", ".segments[].bgp.filters[]"),
        ("DeviceSettingsData", ".segments[].bgp.isEdge"),
        ("DeviceSettingsData", ".segments[].css.provider.logicalId"),
        ("DeviceSettingsData", ".segments[].css.sites"),
        ("DeviceSettingsData", "new unknown_key at .lan.interfaces[].mac_allowlist"),
        ("DeviceSettingsData", "new unknown_key at .routedInterfaces[].gponSettings"),
        ("DeviceSettingsData", "new unknown_key at .segments[].routes.nsd[].metric"),
        ("DeviceSettingsData", "old unknown_field"),
        ("Dicty", "old invalid_value"),
        ("FirewallData[Edge]", ".segments[]"),
        ("FirewallData[Edge]", ".segments[].segment.segmentId"),
        ("FirewallData[Edge]", "new layer at .statefulFirewallSettings"),
        ("Holder", ".uplink.logicalId"),
        ("Mod[Edge]", ".affinity"),
        ("Nets", "new null_refused at .nets[].opt"),
        ("QosData[Profile]", "old exists"),
        ("SegmentCss", "new unknown_key at .config.ipsec_proposal"),
        ("SubOrHop", "old operation"),
        ("Vault", "new masked_secret at .logins[].passWord"),
        ("_Listed[Edge]", ".items[].note"),
    )
)


def _model_rewrites(  # noqa: PLR0913 (the class, its schema, both values and the context)
    model_cls: type,
    root: Object,
    *,
    before: Json,
    after: Json | BaseException,
    new: Reading | Refusal,
    ctx: Context,
) -> bool:
    if isinstance(after, BaseException) or not isinstance(new, Reading):
        return False
    try:
        model = cast("type[BaseModel]", model_cls).model_validate(new.value)
    except ValueError:
        return False
    parsed = cast("Json", model.model_dump(mode="json", by_alias=True))
    return not diff(
        root,
        blank_new_ids(root, before, after),
        blank_new_ids(root, before, parsed),
        ctx.scope,
    )


def compare(
    model_cls: type,
    before: Json,
    patch: object,
    after: Json | BaseException,
    ctx: Context,
) -> Outcome:
    root = schema_of(cast("type[BaseModel]", model_cls))
    new = _reading(root, patch, before, ctx)
    if isinstance(new, Outcome):
        return new
    edits: tuple[Edit, ...] = ()
    if isinstance(after, BaseException):
        if not isinstance(new, Reading):
            return Outcome("both_refused", None, _refusal_text(new))
    elif isinstance(new, Reading):
        edits = diff(
            root,
            blank_new_ids(root, before, after),
            blank_new_ids(root, before, new.value),
            ctx.scope,
        )
        if not edits:
            return Outcome("same", None, "")
    category = classify(
        after, new, patch, edits, ctx.scope.layer, root=root, before=before
    )
    if (
        category is None
        and edits
        and _model_rewrites(
            model_cls, root, before=before, after=after, new=new, ctx=ctx
        )
    ):
        category = "model_rewrites"
    where = (
        wire_path(edits[0].path)
        if edits
        else (
            f"new {_refusal_text(new)}"
            if not isinstance(new, Reading)
            else f"old {_refusal_text(cast('BaseException', after))}"
        )
    )
    if category is None and (model_cls.__name__, where) in _UNRESOLVED:
        category = "unresolved"
    if category is not None:
        return Outcome("listed", category, where)
    return Outcome("differs", None, where)


def _classes(obj: Object, seen: set[type]) -> None:
    if obj.cls in seen:
        return
    seen.add(obj.cls)
    stack = [field.node for field in obj.fields]
    while stack:
        node = stack.pop()
        if isinstance(node, Object):
            _classes(node, seen)
        elif isinstance(node, List):
            stack.append(node.item)
        elif isinstance(node, Map):
            stack.append(node.value)
        elif isinstance(node, Tuple):
            stack.extend(node.items)
        elif isinstance(node, Union):
            stack.extend(node.variants)


def _below_modules() -> dict[type, set[str]]:
    found: dict[type, set[str]] = {}
    for module, cls in MODULE_ROOTS.items():
        seen: set[type] = set()
        _classes(schema_of(cls), seen)
        for klass in seen - {cls}:
            found.setdefault(klass, set()).add(module)
    return found


_BELOW: dict[type, set[str]] = {}


def _origin(cls: type) -> type:
    metadata = cast(
        "dict[str, object] | None", getattr(cls, "__pydantic_generic_metadata__", None)
    )
    origin = None if metadata is None else metadata.get("origin")
    return cls if origin is None else _origin(cast("type", origin))


def module_of(cls: type) -> tuple[str | None, bool]:
    origin = _origin(cls)
    module = next((name for name, root in MODULE_ROOTS.items() if root is origin), None)
    if module is not None:
        return module, True
    if not _BELOW:
        _BELOW.update(_below_modules())
    holders = _BELOW.get(origin, set())
    ruled = holders & MODULE_RULES.keys()
    if len(holders) == 1 or len(ruled) == 1:
        return next(iter(ruled or holders)), True
    return None, not ruled


def _layer(model: VcoModel) -> Layer | None:
    level = model.config_context
    if level is ConfigContext.EDGE:
        return "edge"
    if level is ConfigContext.PROFILE:
        return "profile"
    return None


class _Ready:
    requires_load: ClassVar[bool] = False
    loaded: bool = True


class _Names:
    def __init__(self, inner: IdentityResolver) -> None:
        self.inner: IdentityResolver = inner

    def resolver_for[T](self, identity_type: type[T], /) -> NameTable | None:
        found = self.inner.resolver_for(identity_type)
        if found is None:
            return None
        if hasattr(type(found), "requires_load"):
            return cast("NameTable", found)
        return _Ready()

    def lookup[T](self, key: type[T], name: str, /) -> T:
        return self.inner.lookup(key, name)

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        return self.inner.lookup_by(identity_type, accessor, value)

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return self.inner.identities(identity_type)


def _part(part: object) -> KeyScalar:
    if isinstance(part, str | int | float | bool):
        return part
    return str(part)


class NoJsonFormError(ValueError):
    pass


def _key(key: object) -> str:
    if key is None or isinstance(key, bool):
        raise NoJsonFormError
    if isinstance(key, tuple):
        return key_text(tuple(_part(p) for p in cast("tuple[object, ...]", key)))
    return key if isinstance(key, str) else key_text(_part(key))


def as_json(patch: object) -> object:
    if type(patch) is dict:
        items = cast("dict[object, object]", patch).items()
        converted = {_key(key): as_json(value) for key, value in items}
        if len(converted) != len(items):
            raise NoJsonFormError
        return converted
    if type(patch) is list:
        return [as_json(value) for value in cast("list[object]", patch)]
    if isinstance(patch, IntEnum | StrEnum):
        return patch.value
    return patch


def _profile(model: VcoModel) -> Value:
    binding = cast("Binding | None", getattr(model, "_binding", None))
    if binding is None or binding.parent is None:
        return ABSENT
    return cast("Json", binding.parent.model_dump(mode="json", by_alias=True))


def context_of(model: VcoModel, resolvers: object) -> Context | None:
    module, comparable = module_of(type(model))
    if not comparable:
        return None
    layer = _layer(model)
    return Context(
        scope=Scope(layer, module),
        profile=_profile(model) if layer == "edge" else ABSENT,
        names=None
        if resolvers is None
        else _Names(cast("IdentityResolver", resolvers)),
    )


_ACTIVE: ContextVar[bool] = ContextVar("target_parity_active", default=False)

type MergePatch = Callable[..., object]


def watched(original: MergePatch, outcomes: list[tuple[str, Outcome]]) -> MergePatch:
    def watched_merge_patch(
        self: VcoModel, patch: object, *, resolvers: object = None
    ) -> object:
        if _ACTIVE.get():
            return original(self, patch, resolvers=resolvers)
        token = _ACTIVE.set(True)
        try:
            ctx = context_of(self, resolvers)
            if ctx is None:
                outcomes.append(
                    (type(self).__name__, Outcome("skipped", None, "below a module"))
                )
                return original(self, patch, resolvers=resolvers)
            before = cast("Json", self.model_dump(mode="json", by_alias=True))
            try:
                result = original(self, patch, resolvers=resolvers)
            except (DetachedObjectError, UnboundError) as error:
                guard = Outcome("skipped", None, f"guard {type(error).__name__}")
                outcomes.append((type(self).__name__, guard))
                raise
            except Exception as error:
                outcomes.append(
                    (
                        type(self).__name__,
                        compare(type(self), before, patch, error, ctx),
                    )
                )
                raise
            after = cast("Json", self.model_dump(mode="json", by_alias=True))
            outcomes.append(
                (type(self).__name__, compare(type(self), before, patch, after, ctx))
            )
            return result
        finally:
            _ACTIVE.reset(token)

    return watched_merge_patch


def lines_of(nodeid: str, outcomes: list[tuple[str, Outcome]]) -> list[str]:
    counts = Counter(o.category for _, o in outcomes if o.kind == "listed")
    return sorted(f"{nodeid}\t{category}\t{n}" for category, n in counts.items())


_GOLDEN_LINES: dict[str, list[str]] = {}


def _golden() -> dict[str, list[str]]:
    if not _GOLDEN_LINES and GOLDEN.exists():
        for line in GOLDEN.read_text().splitlines():
            _GOLDEN_LINES.setdefault(line.split("\t", 1)[0], []).append(line)
    return _GOLDEN_LINES


def failure(nodeid: str, outcomes: list[tuple[str, Outcome]]) -> str | None:
    differs = [f"{cls} {o.where}" for cls, o in outcomes if o.kind == "differs"]
    if differs:
        return "a merge and its reading as a document differ: " + "; ".join(differs)
    produced = lines_of(nodeid, outcomes)
    expected = _golden().get(nodeid, [])
    if produced != expected:
        return (
            f"listed changes of reading differ from {GOLDEN.name}: "
            f"expected {expected}, produced {produced}"
        )
    return None


def updating() -> bool:
    return os.environ.get("PYVELO_UPDATE_GOLDEN") == "1"


def reporting() -> bool:
    return os.environ.get("PYVELO_PARITY_REPORT") == "1"


SEEN: list[list[str]] = []
RAN: dict[str, list[str]] = {}


def record(nodeid: str, outcomes: list[tuple[str, Outcome]]) -> None:
    SEEN.extend([nodeid, cls, o.kind, o.category or "", o.where] for cls, o in outcomes)
    RAN[nodeid] = lines_of(nodeid, outcomes)


def write_golden(ran: Mapping[str, list[str]]) -> None:
    kept = {k: v for k, v in _golden().items() if k not in ran}
    lines = sorted(line for group in (*kept.values(), *ran.values()) for line in group)
    _ = GOLDEN.write_text("".join(f"{line}\n" for line in lines))


def summary(seen: list[list[str]]) -> list[str]:
    out = [f"target parity: {len(seen)} merges"]
    out += [f"  {kind}: {n}" for kind, n in sorted(Counter(r[2] for r in seen).items())]
    listed = Counter((r[3], r[1]) for r in seen if r[2] == "listed")
    out += [f"  listed {c} {cls}: {n}" for (c, cls), n in sorted(listed.items())]
    differs = Counter((r[1], r[4]) for r in seen if r[2] == "differs")
    out += [f"  differs {cls} {w}: {n}" for (cls, w), n in sorted(differs.items())]
    skipped = Counter((r[1], r[4]) for r in seen if r[2] == "skipped")
    out += [f"  skipped {cls} {w}: {n}" for (cls, w), n in sorted(skipped.items())]
    return out


def dumps(seen: list[list[str]], ran: Mapping[str, list[str]]) -> str:
    return json.dumps({"seen": seen, "ran": ran})


def loads(text: str) -> tuple[list[list[str]], dict[str, list[str]]]:
    data = cast("dict[str, object]", json.loads(text))
    return (
        cast("list[list[str]]", data["seen"]),
        cast("dict[str, list[str]]", data["ran"]),
    )
