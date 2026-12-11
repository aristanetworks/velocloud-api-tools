import dataclasses
import os
from collections.abc import Iterator, Mapping
from itertools import count
from typing import Any, Final, Literal, cast, get_args

from hypothesis import Phase, event, reject, settings
from hypothesis import strategies as st
from pairing_oracles import selector_of
from pyvelo.client.models.configuration.device_settings.families import block_key, ports
from pyvelo.engine import choices, layers
from pyvelo.engine.annotations import EmptyOmitted
from pyvelo.engine.compose import compose_held
from pyvelo.engine.diff import (
    Add,
    Edit,
    EditError,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
    apply,
    diff,
    diff_at,
)
from pyvelo.engine.document import (
    Context,
    DocumentError,
    document,
    named,
    read_document,
    target,
    turn_on_flags,
)
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.membership import disagreements, holders
from pyvelo.engine.names import NameLookup
from pyvelo.engine.normalize import (
    default_of,
    is_dead,
    is_owned,
    is_readded,
    layer_default,
    new_item_id_field,
)
from pyvelo.engine.objects import OBJECT_KINDS, stored_objects
from pyvelo.engine.pairing import (
    item_step,
    key_fields,
    pair_items,
    value_at,
)
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
)
from pyvelo.engine.places import (
    variant as place_variant,
)
from pyvelo.engine.records import PROFILE_NEEDED_TO_OVERRIDE
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    OBJECTS_ROOT,
    ByValue,
    Field,
    Group,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
    Whole,
    check_value,
    node_objects,
    schema_of,
)
from pyvelo.engine.secrets import (
    HeldSecrets,
    is_mask,
    is_secret,
    reference,
)
from pyvelo.engine.segment_ids import entry_segment
from pyvelo.engine.stated import StatedPlaces
from pyvelo.engine.templates import (
    TABLE,
    Steps,
    declaration,
    family_changed,
    held_at,
    held_family,
    loaded,
    templated,
)
from pyvelo.engine.text import KeyScalar
from pyvelo.engine.validate import MemberLists, memberships
from ui_bases import ui_module, ui_segment_entry

from .backhaul_support import GW, VE, nsd_rule_parts, route_config
from .chooser import Chooser, chance
from .conform import conforms
from .document_names import names_of
from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    qos,
    qos_rule_place,
)
from .ds_typical import (
    kept_addresses,
    own_layer,
    segment_descriptors,
    stored_sections,
    typical_document,
    typical_parts,
    typical_profile,
    ui_shaped,
)
from .generate import generate, opaque
from .mutate import MUTATIONS, edit
from .rows import CHOICE_NAMES, leaf_steps, stated_in, with_value, without
from .schema_support import editable_wires, fixed_list, holds_fixed_list

__all__ = [
    "LAW_MODULES",
    "MUTATIONS",
    "OBJECT_LAW_KINDS",
    "OBJECT_LAW_SECRETS",
    "PROPERTY_SETTINGS",
    "STORED_PLACEHOLDER",
    "ComposedEdge",
    "ObjectCase",
    "cases_of_two",
    "choice_cases",
    "choice_documents",
    "completed",
    "completed_at",
    "composed_edges",
    "conforms",
    "documents",
    "documents_and_edits",
    "edit",
    "edited",
    "generate",
    "key_scalars",
    "object_cases",
    "opaque_json",
    "paired_profiles",
    "patches",
    "paths",
    "raw_and_edits",
    "reachable",
    "referenced_secrets",
    "stored_object_rows",
    "stored_qos",
    "strip_extras",
    "strip_secrets",
    "three_way_cases",
    "values",
]

PROPERTY_SETTINGS = settings(
    deadline=None,
    max_examples=int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "100")),
)

KNOWN_FAILURE_SETTINGS = settings(
    PROPERTY_SETTINGS, phases=(Phase.explicit, Phase.reuse, Phase.generate)
)

LAW_MODULES: tuple[str, ...] = ("QOS", "firewall", "deviceSettings")

type Option = st.SearchStrategy[tuple[Step, Node]]

_POSITIONS = st.integers(min_value=0, max_value=6)


def key_scalars() -> st.SearchStrategy[KeyScalar]:
    return st.one_of(
        st.text(min_size=1),
        st.integers(),
        st.floats(allow_nan=False, allow_infinity=False),
        st.booleans(),
    )


def _keys(parts: int) -> st.SearchStrategy[KeyScalar | tuple[KeyScalar, ...]]:
    if parts == 1:
        return key_scalars()
    return st.tuples(*[key_scalars() for _ in range(parts)])


def _entry_keys(node: Map) -> st.SearchStrategy[str | int]:
    literals = [arg for t in node.key.types for arg in get_args(t)]
    if literals:
        return st.sampled_from(literals)
    if all(t is int for t in node.key.types):
        return st.integers()
    return st.text()


def _leaf(node: Node) -> bool:
    return isinstance(node, Scalar | Opaque) or (
        isinstance(node, List) and isinstance(node.identity, Whole)
    )


def _fields(fields: list[Field]) -> list[Option]:
    pairs = [(FieldStep(f.wire), f.node) for f in fields]
    deep = [pair for pair in pairs if not _leaf(pair[1])]
    if not pairs:
        return []
    return [st.sampled_from(pairs), *([st.sampled_from(deep)] * 6 if deep else [])]


def _positions(node: List | Tuple) -> list[Option]:
    if isinstance(node, Tuple):
        return [
            st.sampled_from([(AtStep(i), item) for i, item in enumerate(node.items)])
        ]
    if isinstance(node.identity, Whole):
        return []
    return [st.builds(lambda i: (AtStep(i), node.item), _POSITIONS)]


def _keyed(node: List) -> list[Option]:
    match node.identity:
        case Keyed(key=parts):
            keys = _keys(len(parts))
        case ByValue():
            keys = _keys(1)
        case _:
            return []
    return [st.builds(lambda k: (ItemStep(k), node.item), keys)]


def _list_options(node: List) -> list[Option]:
    return [*_keyed(node), *_positions(node)]


def _union_options(node: Union) -> list[Option]:
    fields: list[Field] = []
    seen: set[str] = set()
    for variant in node.variants:
        if isinstance(variant, Object):
            for field in variant.fields:
                if field.wire not in seen:
                    seen.add(field.wire)
                    fields.append(field)
    first = next((v for v in node.variants if isinstance(v, List | Tuple)), None)
    keyed = next(
        (
            v
            for v in node.variants
            if isinstance(v, List) and isinstance(v.identity, Keyed | ByValue)
        ),
        None,
    )
    return [
        *_fields(fields),
        *([] if first is None else _positions(first)),
        *([] if keyed is None else _keyed(keyed)),
    ]


def _options(node: Node) -> list[Option]:
    match node:
        case Object():
            return _fields(list(node.fields))
        case Union():
            return _union_options(node)
        case List():
            return _list_options(node)
        case Tuple():
            return _positions(node)
        case Map():
            return [st.builds(lambda k: (EntryStep(k), node.value), _entry_keys(node))]
        case Scalar() | Opaque():
            return []


@st.composite
def paths(draw: st.DrawFn, root: Object, max_depth: int = 8) -> Path:
    node: Node = root
    path = Path()
    for _ in range(max_depth):
        options = _options(node)
        if not options or draw(st.integers(min_value=0, max_value=15)) == 0:
            break
        step, node = draw(st.one_of(options))
        path = path.child(step)
    event(f"path depth {len(path.steps)}")
    return path


def opaque_json() -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: opaque(rng, 3))


def values(node: Node, *, max_depth: int = 6) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: generate(node, rng, max_depth=max_depth)
    )


UI_SHARE: Final = float(os.environ.get("PYVELO_UI_SHARE", "0.1"))
_BASE_MODULES: Final = {"QOS": "rules", "firewall": "outbound"}


def _rule_subset(rng: Chooser, items: list[Json]) -> list[Json]:
    return [item for item in items if chance(rng, 0.5)]


def base_module(root: Object, rng: Chooser, layer: Layer | None) -> Json | None:
    module = next(
        (m for m in _BASE_MODULES if schema_of(MODULE_ROOTS[m]) is root), None
    )
    if module is None or layer is None or not chance(rng, UI_SHARE):
        return None
    doc = cast(
        "dict[str, Json]",
        ui_module(
            module,
            layer=layer,
            family=rng.choice(("edge6X0", "virtual", "edge7105g")),
        ),
    )
    entries = cast("list[dict[str, Json]]", doc["segments"])
    doc["segments"] = [entries[0], *(e for e in entries[1:] if chance(rng, 0.5))]
    for entry in cast("list[dict[str, Json]]", doc["segments"]):
        items = entry.get(_BASE_MODULES[module])
        if is_list(items):
            entry[_BASE_MODULES[module]] = _rule_subset(rng, items)
    for key in ("inbound", "inboundV6"):
        items = doc.get(key)
        if is_list(items):
            doc[key] = _rule_subset(rng, items)
    return edit(root, doc, rng) if chance(rng, 0.5) else doc


def _base_descriptors() -> list[dict[str, Any]]:
    held = ui_module("firewall", layer="profile")["segments"]
    return [dict(entry["segment"]) for entry in held]


def _shared_segments(root: Object, doc: Json, layer: Layer | None) -> Json:
    module = next(
        (m for m in _BASE_MODULES if schema_of(MODULE_ROOTS[m]) is root), None
    )
    held = doc.get("segments") if is_dict(doc) else None
    if module is None or layer != "profile" or not is_dict(doc) or not is_list(held):
        return doc
    by_id: dict[object, Json] = {}
    for entry in reversed(held):
        segment = entry.get("segment") if is_dict(entry) else None
        if is_dict(segment):
            by_id[segment.get("segmentId")] = entry
    return {
        **doc,
        "segments": [
            by_id.get(d["segmentId"]) or ui_segment_entry(module, d, layer=layer)
            for d in _base_descriptors()
        ],
    }


def _drawn(
    root: Object,
    rng: Chooser,
    *,
    max_depth: int = 6,
    layer: Layer | None = None,
    profile: Value = ABSENT,
) -> Json:
    share = 0.0 if layer is None else UI_SHARE
    found = typical_document(root, rng, layer, share, profile)
    if found is None:
        found = base_module(root, rng, layer)
        if found is not None:
            return found
        raw = generate(root, rng, max_depth=max_depth, extras=True)
        shaped = ui_shaped(root, typical_parts(root, raw), layer or "edge")
        found = stored_sections(root, shaped, layer or "edge", profile)
    elif layer is not None:
        found = stored_sections(root, ui_shaped(root, found, layer), layer, profile)
    return own_layer(root, found, layer)


def drawn(
    root: Object,
    rng: Chooser,
    *,
    max_depth: int = 6,
    layer: Layer | None = None,
    profile: Value = ABSENT,
) -> Json:
    found = _drawn(root, rng, max_depth=max_depth, layer=layer, profile=profile)
    return _shared_segments(root, found, layer)


def documents(
    root: Object, layer: Layer | None = None, *, profile: Value = ABSENT
) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: drawn(root, rng, layer=layer, profile=profile)
    )


def _paired_profile(root: Object, rng: Chooser) -> Json:
    found = typical_profile(root, rng, UI_SHARE)
    if found is None:
        return drawn(root, rng, layer="profile")
    shaped = stored_sections(root, ui_shaped(root, found, "profile"), "profile")
    return own_layer(root, shaped, "profile")


def paired_profiles(root: Object) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(
        lambda rng: strip_secrets(root, _paired_profile(root, rng))
    )


def edited(root: Object, doc: Json) -> st.SearchStrategy[Json]:
    return st.randoms(use_true_random=False).map(lambda rng: edit(root, doc, rng))


def _document_and_edit(
    root: Object, rng: Chooser, max_depth: int, layer: Layer | None
) -> tuple[Json, Json]:
    doc = drawn(root, rng, max_depth=max_depth, layer=layer)
    return doc, _shared_segments(root, edit(root, doc, rng), layer)


def documents_and_edits(
    root: Object, *, max_depth: int = 6, layer: Layer | None = None
) -> st.SearchStrategy[tuple[Json, Json]]:
    return st.randoms(use_true_random=False).map(
        lambda rng: _document_and_edit(root, rng, max_depth, layer)
    )


def strip_extras(value: Json) -> Json:
    if is_dict(value):
        return {
            key: strip_extras(item)
            for key, item in value.items()
            if not key.startswith("extra_")
        }
    if is_list(value):
        return [strip_extras(item) for item in value]
    return value


_SEGMENT_ROOTS: Final = tuple(schema_of(MODULE_ROOTS[m]) for m in ("QOS", "firewall"))


def _with_segment_id(index: int, entry: Json) -> Json:
    segment = entry.get("segment") if is_dict(entry) else None
    if not is_dict(entry) or not is_dict(segment):
        return entry
    if entry_segment(entry) is not None:
        return entry
    return {**entry, "segment": {**segment, "segmentId": index}}


def _with_segment_ids(raw: Json) -> Json:
    held = raw.get("segments") if is_dict(raw) else None
    if not is_dict(raw) or not is_list(held):
        return raw
    return {**raw, "segments": [_with_segment_id(i, e) for i, e in enumerate(held)]}


def _raw_and_edit(
    root: Object, rng: Chooser, max_depth: int, layer: Layer | None, profile: Value
) -> tuple[Json, Json]:
    raw = drawn(root, rng, max_depth=max_depth, layer=layer, profile=profile)
    if any(root is held for held in _SEGMENT_ROOTS):
        raw = _with_segment_ids(raw)
    changed = _shared_segments(root, edit(root, strip_extras(raw), rng), layer)
    return raw, typical_parts(root, changed)


def raw_and_edits(
    root: Object,
    *,
    max_depth: int = 6,
    layer: Layer | None = None,
    profile: Value = ABSENT,
) -> st.SearchStrategy[tuple[Json, Json]]:
    return st.randoms(use_true_random=False).map(
        lambda rng: _raw_and_edit(root, rng, max_depth, layer, profile)
    )


_PLACEHOLDER = "{ENCRYPTED}placeholder"
STORED_PLACEHOLDER: Final = _PLACEHOLDER


def _without_secrets(place: Place, value: Json) -> Json:
    chosen = place_variant(place, value)
    if chosen is None:
        return value
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return {
            key: _PLACEHOLDER
            if is_secret(child.field)
            else _without_secrets(child, value[key])
            for key, child in object_children(chosen, value)
            if not is_secret(child.field) or _required(child.field)
        }
    if isinstance(node, List) and is_list(value):
        return [
            _without_secrets(item_place(chosen, AtStep(index)), item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Tuple) and is_list(value):
        return [
            _without_secrets(tuple_place(chosen, index), item)
            if index < len(node.items)
            else item
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _without_secrets(entry_place(chosen, key), item)
            for key, item in value.items()
        }
    return value


def _completed(place: Place, value: Json, scope: Scope, held: Value) -> Json:
    chosen = place_variant(place, value)
    if chosen is None:
        return value
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        before = held if is_dict(held) else {}
        done = {
            key: _completed(child, value[key], scope, before.get(key, ABSENT))
            for key, child in object_children(chosen, value)
        }
        if is_dict(held):
            return _made_local(
                chosen, scope, _one_family(chosen, scope, done, held), held
            )
        return templated(chosen, scope, done)
    if isinstance(node, List) and is_list(value):
        before = held if is_list(held) else []
        matching = pair_items(chosen, before, value, scope)
        old_of = {j: i for i, j in matching.pairs}
        return [
            _completed(
                item_place(chosen, AtStep(index)),
                item,
                scope,
                before[old_of[index]] if index in old_of else ABSENT,
            )
            for index, item in enumerate(value)
        ]
    return value


def _one_family(
    place: Place, scope: Scope, value: dict[str, Json], held: dict[str, Json]
) -> dict[str, Json]:
    row = declaration(TABLE, place, scope)
    if row is None or not isinstance(place.node, Object):
        return value
    node = place.node
    change = loaded(row.file).family_change
    family, was = held_family(place, scope, value), held_family(place, scope, held)
    if change is None or family is None or family == was:
        return value
    dropped = change.drop.get(family, ())

    def changed(steps: Steps) -> bool:
        now = held_at(node, value, steps)
        return not isinstance(now, Absent) and not same_json(
            now, held_at(node, held, steps)
        )

    result, _ = family_changed(
        place,
        scope,
        value,
        (was, family),
        lambda steps: steps not in dropped and changed(steps),
    )
    return result


def _handed_back(
    value: dict[str, Json], node: Object, group: Group, held: dict[str, Json]
) -> dict[str, Json]:
    members = [node.field(attr) for attr in group.members]
    gone = any(
        layers.is_local(m, held.get(m.wire, ABSENT))
        and not layers.is_local(m, value.get(m.wire, ABSENT))
        for m in members
    )
    if not gone:
        return value
    result = dict(value)
    for m in members:
        if m.wire not in result or not layers.is_local(m, result[m.wire]):
            continue
        back = layers.inherit(m, result[m.wire], ABSENT)
        if isinstance(back, Absent):
            del result[m.wire]
        else:
            result[m.wire] = back
    return result


def _made_local(
    place: Place, scope: Scope, value: dict[str, Json], held: dict[str, Json]
) -> dict[str, Json]:
    node = place.node
    if scope.layer != "edge" or not isinstance(node, Object):
        return value
    result = value
    for group in node.groups:
        anchor = node.field(group.anchor)
        if layers.is_local(anchor, anchor.held_value(held)):
            result = _handed_back(result, node, group, held)
            continue
        members = [node.field(attr) for attr in group.members]
        stated = [
            m
            for m in members
            if m.wire in value
            and not same_json(value[m.wire], held.get(m.wire, ABSENT))
        ]
        if not stated or not all(layers.is_local(m, value[m.wire]) for m in stated):
            continue
        if all(
            layers.runs_as(
                field_place(place, m),
                held.get(m.wire, ABSENT),
                ABSENT,
                value[m.wire],
                scope,
            )
            for m in stated
        ):
            continue
        result = dict(result)
        for m in members:
            old = value.get(m.wire, ABSENT)
            if m in stated or layers.is_local(m, old):
                continue
            try:
                result[m.wire] = layers.group_copy(
                    field_place(place, m), old, ABSENT, scope, group
                )
            except DocumentError:
                continue
    return result


def completed(root: Object, value: Json, scope: Scope, held: Value = ABSENT) -> Json:
    return _completed(root_place(root), value, scope, held)


def completed_at(place: Place, value: Json, scope: Scope, held: Value = ABSENT) -> Json:
    return _completed(place, value, scope, held)


def _required(named: Field | None) -> bool:
    return named is not None and named.required


def strip_secrets(root: Object, value: Json) -> Json:
    return _without_secrets(root_place(root), value)


def referenced_secrets(
    document: Json, held: HeldSecrets, numbers: Iterator[int]
) -> Json:
    if is_mask(document):
        return reference(held.put(f"SENTINEL-{next(numbers)}"))
    if is_dict(document):
        return {
            key: referenced_secrets(item, held, numbers)
            for key, item in document.items()
        }
    if is_list(document):
        return [referenced_secrets(item, held, numbers) for item in document]
    return document


def _dead_differs(place: Place, a: Value, b: Value) -> bool:
    if is_dead(place):
        return isinstance(a, Absent) != isinstance(b, Absent) or not same_json(
            cast("Json", a), cast("Json", b)
        )
    chosen = place_variant(place, b) if is_dict(b) else None
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(b):
        return False
    held = a if is_dict(a) else {}
    return any(
        _dead_differs(child, held.get(key, ABSENT), b[key])
        for key, child in object_children(chosen, b)
    )


def _default_changes_dead(child: Place, held: Json, scope: Scope) -> bool:
    if child.field is None:
        return False
    default = default_of(child.field, scope)
    return not isinstance(default, Absent) and _dead_differs(child, held, default)


def _null_removes(named: Field | None, scope: Scope) -> bool:
    return named is not None and layers.null_reads_as(named, scope) == "remove"


type _Unreachable = Literal["readded removed", "inherited changed"]

_UNREACHABLE: tuple[_Unreachable, ...] = get_args(_Unreachable.__value__)


@dataclasses.dataclass(slots=True)
class _Reachable:
    scope: Scope
    rule: _Unreachable | None = None
    ids: Iterator[int] = dataclasses.field(default_factory=count)
    taken: frozenset[str] = frozenset()

    def value(self, place: Place, a: Value, b: Json) -> Json:
        chosen = place_variant(place, b)
        if chosen is None:
            return b
        node = chosen.node
        if isinstance(node, Object) and is_dict(b):
            was = place_variant(place, a) if is_dict(a) else None
            rebuilt = was is not None and was.node != node
            return self.object(chosen, ABSENT if rebuilt else a, b, before=a)
        if isinstance(node, List) and is_list(b):
            return self.items(chosen, a, b)
        if isinstance(node, Map) and is_dict(b):
            held = a if is_dict(a) else {}
            return {
                key: self.value(entry_place(chosen, key), held.get(key, ABSENT), item)
                for key, item in b.items()
            }
        return b

    def object(
        self, chosen: Place, a: Value, b: dict[str, Json], *, before: Value
    ) -> Json:
        held = a if is_dict(a) else {}
        out: dict[str, Json] = {}
        for key, child in object_children(chosen, b):
            if not held and is_owned(child, self.scope):
                continue
            if (
                b[key] is None
                and held.get(key, ABSENT) is not None
                and _null_removes(child.field, self.scope)
            ):
                continue
            found = self.field(child, held.get(key, ABSENT), b[key])
            if not isinstance(found, Absent):
                out[key] = found
        was = before if is_dict(before) else {}
        for key, child in object_children(chosen, was):
            if key not in b and _default_changes_dead(child, was[key], self.scope):
                out[key] = was[key]
        if self.rule == "readded removed":
            for key, child in object_children(chosen, held):
                if key not in b and is_readded(child, self.scope):
                    out[key] = held[key]
        return self.flagged(chosen, a, out)

    def flagged(self, chosen: Place, a: Value, out: dict[str, Json]) -> Json:
        node = chosen.node
        assert isinstance(node, Object)
        held = a if is_dict(a) else {}
        for flag in layers.flag_fields(node):
            if layers.is_marker(flag):
                out.pop(flag.wire, None)
                if flag.wire in held:
                    out[flag.wire] = held[flag.wire]
        before = held if is_dict(a) else ABSENT
        turned = turn_on_flags(node, before, out, self.scope, place=chosen)
        if self.scope.layer != "edge":
            return turned
        return layers.derived_nested(node, turned, before)

    def field(self, child: Place, a: Value, b: Json) -> Value:
        if choices.declared_deprecated(child, self.scope):
            return a
        found = self.chosen(child, a, b)
        named = child.field
        if (
            named is not None
            and named.annotation(EmptyOmitted) is not None
            and found == []
            and a != []
        ):
            return ABSENT
        return found

    def chosen(self, child: Place, a: Value, b: Json) -> Value:
        named = child.field
        if (
            self.rule != "inherited changed"
            or named is None
            or not layers.inherits_here(named, self.scope)
        ):
            return self.value(child, a, b)
        if layers.is_local(named, b):
            if not layers.is_local(named, a) and self.runs_as(child, named, a, b):
                return a
            return self.value(child, a, b)
        if layers.is_local(named, a):
            return layers.inherit(named, a, ABSENT)
        return a

    def runs_as(self, child: Place, named: Field, a: Value, b: Json) -> bool:
        runs = layers.runs_with(named, a, ABSENT, self.scope)
        if isinstance(runs, Absent):
            return False
        was = layers.make_local(named, runs)
        return not diff_at(child, was, layers.make_local(named, b), self.scope)

    def items(self, chosen: Place, a: Value, b: list[Json]) -> Json:
        stored = a if is_list(a) else []
        paired = {j: i for i, j in pair_items(chosen, stored, b, self.scope).pairs}
        out: list[Json] = []
        for j, item in enumerate(b):
            at = item_place(chosen, AtStep(j))
            if j in paired:
                out.append(self.value(at, stored[paired[j]], item))
            else:
                out.append(self.value(at, ABSENT, self.with_id(at, item)))
        return out

    def with_id(self, at: Place, item: Json) -> Json:
        chosen = place_variant(at, item)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(item):
            return item
        id_field = new_item_id_field(chosen.node)
        if id_field is None or any(k in item for k in (id_field.wire, *id_field.keys)):
            return item
        return {**item, id_field.wire: self.fresh_id()}

    def fresh_id(self) -> str:
        while (made := f"00000000-0000-4000-8000-{next(self.ids):012d}") in self.taken:
            pass
        return made


def _strings(value: Json) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif is_list(value):
        for item in value:
            yield from _strings(item)
    elif is_dict(value):
        for item in value.values():
            yield from _strings(item)


def reachable(
    root: Object, s: Json, t: Json, scope: Scope, rule: _Unreachable | None = None
) -> Json:
    found = _Reachable(scope, rule, taken=frozenset(_strings(s))).value(
        root_place(root), s, t
    )
    for here in holders(root_place(root)):
        found = _members_following(here, s, found, scope)
    return found


def _wanted(
    here: Place, rows: MemberLists, held: Json | None, key: Json, scope: Scope
) -> Json:
    if not is_dict(held) or not is_list(groups := held.get(rows.groups.wire)):
        return None
    one: list[Json] = [
        g for g in groups if is_dict(g) and g.get(rows.declared.key) == key
    ]
    alone: dict[str, Json] = {**held, rows.groups.wire: one}
    at = FieldStep(rows.groups.wire)
    for path, listed, wanted in disagreements(here, alone, ABSENT, scope):
        if path.steps[len(here.path.steps)] == at:
            return [listed, wanted]
    return None


def _row_names(rows: MemberLists, held: Json | None) -> set[str]:
    listed = held.get(rows.rows.wire) if is_dict(held) else None
    return {
        name
        for row in (listed if is_list(listed) else [])
        if is_dict(row) and isinstance(name := row.get(rows.declared.named_by), str)
    }


def _members_following(here: Place, s: Json, t: Json, scope: Scope) -> Json:
    keys = tuple(step.wire for step in here.path.steps if isinstance(step, FieldStep))
    found_held, stored = _at_keys(t, keys), _at_keys(s, keys)
    if not isinstance(here.node, Object) or not is_dict(found_held):
        return t
    held: dict[str, Json] = found_held
    for rows in memberships(here.node):
        groups = held.get(rows.groups.wire)
        if not is_list(groups):
            continue
        out: list[Json] = []
        for group in groups:
            key = group.get(rows.declared.key) if is_dict(group) else None
            found = _wanted(here, rows, held, key, scope)
            if not is_list(found) or found == _wanted(here, rows, stored, key, scope):
                out.append(group)
            else:
                gone = _row_names(rows, stored) - _row_names(rows, held)
                kept: list[Json] = [
                    m for m in cast("list[Json]", found[1]) if m not in gone
                ]
                out.append(
                    {**cast("dict[str, Json]", group), rows.declared.members: kept}
                )
        held = {**held, rows.groups.wire: out}
    return _put_at(t, keys, held)


def fields_at(root: Object, path: Path) -> list[Field]:
    nodes: list[Node] = [root]
    fields: list[Field] = []
    for step in path.steps:
        reached: list[Node] = []
        fields = []
        for node in flat(nodes):
            match node, step:
                case Object(), FieldStep(wire=wire) if (
                    found := node.by_key(wire)
                ) is not None:
                    fields.append(found)
                    reached.append(found.node)
                case List(), ItemStep() | AtStep():
                    reached.append(node.item)
                case Tuple(), AtStep(index=index) if index < len(node.items):
                    reached.append(node.items[index])
                case Map(), EntryStep():
                    reached.append(node.value)
                case _:
                    pass
        nodes = reached
    return fields


def flat(nodes: list[Node]) -> Iterator[Node]:
    for node in nodes:
        if isinstance(node, Union):
            yield from flat(list(node.variants))
        else:
            yield node


def _invalid_in(root: Object, s: Json, t: Json, scope: Scope) -> set[str]:
    stored = set(check_value(root, s, scope.layer))
    return {
        kind
        for loc, kind in check_value(root, t, scope.layer)
        if (loc, kind) not in stored
    }


def _all_at(value: Json, steps: tuple[Step, ...]) -> list[Json]:
    found = [value]
    for step in steps:
        reached: list[Json] = []
        for here in found:
            if isinstance(step, FieldStep) and is_dict(here) and step.wire in here:
                reached.append(here[step.wire])
            elif isinstance(step, AtStep | ItemStep) and is_list(here):
                reached.extend(here)
        found = reached
    return found


def _named(items: list[Json], name: Json) -> list[dict[str, Json]]:
    return [item for item in items if is_dict(item) and item.get("name") == name]


def _held_under(stored: list[Json], name: Json, rest: tuple[Step, ...]) -> list[Json]:
    return [held for other in _named(stored, name) for held in _all_at(other, rest)]


def _newly_deprecated(steps: tuple[Step, ...], s: Json, t: Json) -> bool:
    cut = max(
        (i for i, step in enumerate(steps) if isinstance(step, AtStep | ItemStep)),
        default=None,
    )
    if cut is None:
        return False
    last, rest = steps[cut], steps[cut + 1 :]
    lists = [x for x in _all_at(t, steps[:cut]) if is_list(x)]
    items: list[Json] = []
    if isinstance(last, AtStep):
        items = [x[last.index] for x in lists if last.index < len(x)]
    elif isinstance(last, ItemStep):
        items = list(_named([i for x in lists for i in x], cast("Json", last.key)))
    stored = _all_at(s, steps[: cut + 1])
    return any(
        value not in _held_under(stored, item.get("name"), rest)
        for item in items
        if is_dict(item)
        for value in _all_at(item, rest)
    )


def _without_layer_fills(node: Node, value: Json, scope: Scope) -> Json:
    nodes = list(flat([node]))
    if is_list(value):
        items = [n.item for n in nodes if isinstance(n, List)]
        if not items:
            return value
        return [_without_layer_fills(items[0], v, scope) for v in value]
    if not is_dict(value):
        return value
    objects = [o for n in nodes for o in node_objects(n)]
    kept: dict[str, Json] = {}
    for key, held in value.items():
        field = next((f for o in objects if (f := o.by_key(key)) is not None), None)
        if field is None:
            kept[key] = held
        elif not _is_layer_fill(field, key, held, scope):
            kept[key] = _without_layer_fills(field.node, held, scope)
    return kept


def _is_layer_fill(field: Field, key: str, held: Json, scope: Scope) -> bool:
    if key == "ref":
        return default_of(field, scope) == held
    layered = layer_default(field, scope)
    return not isinstance(layered, Absent) and same_json(layered, held)


def fills_its_layer_defaults(
    root: Object, held: StatedPlaces, edit: Edit, scope: Scope
) -> bool:
    if not isinstance(edit, Set) or not isinstance(edit.before, Absent):
        return False
    after = edit.after
    if not is_dict(after):
        return False
    for found in fields_at(root, edit.path):
        rest = _without_layer_fills(found.node, after, scope)
        if not same_json(rest, after) and not held.unheld(
            [Set(edit.path, edit.before, rest)]
        ):
            return True
    return False


def takes_over_without_a_profile(
    root: Object, error: DocumentError, scope: Scope
) -> bool:
    return (
        error.rule == "profile_needed"
        and scope.layer == "edge"
        and error.data.get("why") == PROFILE_NEEDED_TO_OVERRIDE
        and (
            any(layers.inherits_here(f, scope) for f in fields_at(root, error.path))
            or _flagged_item(root, error.path)
        )
    )


def _flagged_item(root: Object, path: Path) -> bool:
    if not path.steps or not isinstance(path.steps[-1], ItemStep):
        return False
    lists = [f.node for f in fields_at(root, Path(path.steps[:-1]))]
    items = [n.item for n in flat(lists) if isinstance(n, List)]
    return any(isinstance(n, Object) and layers.flag_fields(n) for n in flat(items))


def expected_refusal(
    root: Object, error: DocumentError, s: Json, t: Json, scope: Scope
) -> bool:
    last = error.path.steps[-1] if error.path.steps else None
    if takes_over_without_a_profile(root, error, scope):
        return True
    if error.rule == "invalid":
        return error.data.get("type") in _invalid_in(root, s, t, scope)
    if error.rule == "deprecated":
        return _newly_deprecated(error.path.steps, s, t)
    if error.rule == "layer":
        return any(
            not layers.writable(named, scope.layer)
            for named in fields_at(root, error.path)
        )
    return (
        error.rule in {"directive", "unknown_key"}
        and isinstance(last, FieldStep)
        and last.wire.startswith(("extra_", "added_"))
    )


_LAYERS: tuple[Layer, ...] = ("edge", "profile")


@st.composite
def reachable_edits(draw: st.DrawFn, root: Object, s: Json, scope: Scope) -> Json:
    drawn = strip_secrets(root, draw(edited(root, s)))
    t = reachable(root, s, drawn, scope)
    for rule in _UNREACHABLE:
        if not same_json(reachable(root, s, drawn, scope, rule), t):
            event(f"unreachable: {rule}")
            reject()
    return t


@st.composite
def cases_of_two(draw: st.DrawFn) -> tuple[str, Layer, Json, Json]:
    module = draw(st.sampled_from(LAW_MODULES))
    layer = draw(st.sampled_from(_LAYERS))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s = strip_secrets(root, draw(documents(root, layer)))
    t = completed(root, draw(reachable_edits(root, s, scope)), scope, s)
    try:
        doc = document(root, diff(root, s, t, scope), s, scope)
    except DocumentError as error:
        if error.rule != "not_expressible":
            raise
        event("not expressible")
        reject()
    try:
        _ = target(root, doc, s, ctx=Context(scope))
    except DocumentError as error:
        if not expected_refusal(root, error, s, t, scope):
            raise
        event(f"document refused: {error.rule}")
        reject()
    event("document read")
    return module, layer, s, t


_ATTEMPTS = 6

type _Site = tuple[tuple[str, ...], Place, list[Json]]


def _sites(
    place: Place, stored: Json, scope: Scope, at: tuple[str, ...], out: list[_Site]
) -> None:
    chosen = place_variant(place, stored)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(stored):
        for key, child in object_children(chosen, stored):
            if child.field is not None:
                _sites(child, stored[key], scope, (*at, child.field.attr), out)
    elif isinstance(node, Map) and is_dict(stored):
        for key, item in stored.items():
            _sites(entry_place(chosen, key), item, scope, (*at, key), out)
    elif isinstance(node, List) and isinstance(node.identity, Keyed):
        _list_sites(chosen, stored, scope, at, out)


def _list_sites(
    chosen: Place, stored: Json, scope: Scope, at: tuple[str, ...], out: list[_Site]
) -> None:
    items = stored if is_list(stored) else []
    held = fixed_list(chosen.field)
    open_ = editable_wires(chosen.field)
    if not held:
        out.append((at, chosen, items))
    for index, item in enumerate(items):
        selector = selector_of(chosen, items, index, scope)
        there = item_place(chosen, item_step(chosen, items, index, scope))
        if not held:
            _sites(there, item, scope, (*at, selector), out)
            continue
        body = place_variant(there, item)
        if body is None or not isinstance(body.node, Object) or not is_dict(item):
            continue
        for key, child in object_children(body, item):
            if child.field is not None and child.field.wire in open_:
                inner = (*at, selector, child.field.attr)
                _sites(child, item[key], scope, inner, out)


def _usable(doc: Json, at: tuple[str, ...]) -> bool:
    for key in at:
        if not is_dict(doc):
            return False
        if key not in doc:
            return True
        doc = doc[key]
    return is_dict(doc)


def _lookup(doc: Json, at: tuple[str, ...]) -> dict[str, Json]:
    for key in at:
        assert is_dict(doc)
        doc = doc.get(key, {})
    assert is_dict(doc)
    return doc


def _put(doc: Json, at: tuple[str, ...], selector: str, body: Json) -> Json:
    assert is_dict(doc)
    if not at:
        return {**doc, selector: body}
    return {**doc, at[0]: _put(doc.get(at[0], {}), at[1:], selector, body)}


def _required_body(chosen: Place, rng: Chooser) -> dict[str, Json] | None:
    node = chosen.node
    assert isinstance(node, List)
    item = node.item
    if not isinstance(item, Object):
        return None
    taken = {f.wire for chain in key_fields(chosen) or () for f in chain[:1]}
    return {
        f.attr: generate(f.node, rng, max_depth=2)
        for f in item.fields
        if f.required and f.wire not in taken
    }


def _item_operation(
    doc: Json, site: _Site, scope: Scope, rng: Chooser, serial: int
) -> Json:
    at, chosen, items = site
    here = _lookup(doc, at)
    node = chosen.node
    whole = isinstance(node, List) and holds_fixed_list(node.item)
    options = [
        "delete",
        "add",
        *(["position"] if items else []),
        *(["replace"] if items and not whole else []),
    ]
    match rng.choice(options):
        case "delete":
            event("item operation: delete")
            return _put(doc, at, f"__fresh_{serial}", {"_op": "delete"})
        case "add":
            body = _required_body(chosen, rng)
            if body is None:
                return doc
            event("item operation: add")
            return _put(doc, at, f"__fresh_{serial}", body)
        case "replace":
            body = _required_body(chosen, rng)
            if body is None:
                return doc
            event("item operation: replace")
            selector = selector_of(chosen, items, rng.randrange(len(items)), scope)
            return _put(doc, at, selector, {"_op": "replace", **body})
        case _:
            event("item operation: position")
            selector = selector_of(chosen, items, rng.randrange(len(items)), scope)
            held = here.get(selector, {})
            assert is_dict(held)
            body = {**held, "_position": rng.choice(["first", "last"])}
            return _put(doc, at, selector, body)


def _subset(value: Json, rng: Chooser) -> Json:
    if not is_dict(value) or not value:
        return value
    keys = [key for key in value if rng.random() < 0.6]
    keep = keys or [rng.choice(list(value))]
    return {key: _subset(value[key], rng) for key in keep}


def _objects(
    place: Place, doc: Json, at: tuple[str, ...], found: list[tuple[str, ...]]
) -> None:
    obj = place.node
    if not isinstance(obj, Object) or not is_dict(doc):
        return
    for key, value in doc.items():
        named = obj.by_key(key)
        if (
            named is None
            or not isinstance(named.node, Object)
            or not is_dict(value)
            or any(k.startswith("_") for k in value)
        ):
            continue
        found.append((*at, key))
        _objects(field_place(place, named), value, (*at, key), found)


def _exact_at(doc: Json, at: tuple[str, ...]) -> Json:
    assert is_dict(doc)
    if len(at) == 1:
        return {**doc, at[0]: {"_exact": doc[at[0]]}}
    return {**doc, at[0]: _exact_at(doc[at[0]], at[1:])}


def _with_exact(root: Object, doc: Json, rng: Chooser) -> Json:
    found: list[tuple[str, ...]] = []
    _objects(root_place(root), doc, (), found)
    if not found or not chance(rng, 0.3):
        return doc
    event("exact object")
    return _exact_at(doc, rng.choice(found))


def _with_operations(
    root: Object, doc: Json, s: Json, scope: Scope, rng: Chooser
) -> Json:
    sites: list[_Site] = []
    _sites(root_place(root), s, scope, (), sites)
    sites = [site for site in sites if _usable(doc, site[0])]
    for serial in range(rng.randrange(0, 3)):
        if sites:
            doc = _item_operation(doc, rng.choice(sites), scope, rng, serial)
    return _with_exact(root, doc, rng)


def _expressible(
    root: Object, s: Json, scope: Scope, rng: Chooser
) -> tuple[Json, Json] | None:
    for _ in range(_ATTEMPTS):
        t = own_layer(root, strip_secrets(root, edit(root, s, rng)), scope.layer)
        t = kept_addresses(root, s, t)
        try:
            return t, document(root, diff(root, s, t, scope), s, scope)
        except DocumentError as error:
            if error.rule != "not_expressible":
                raise
            event("not expressible")
    return None


def _exported(  # noqa: PLR0913 (the value, its scope and profile, and the form)
    root: Object,
    value: Json,
    scope: Scope,
    rng: Chooser,
    *,
    complete: bool,
    profile: Value,
) -> Json:
    found = named(root, value, scope, profile=profile)
    if complete and rng.random() < 0.5:
        event("complete export")
        return found
    assert is_dict(found)
    return {key: item for key, item in found.items() if key != "_form"}


@st.composite
def patches(  # noqa: PLR0913 (the stored value, its scope and profile, and the form)
    draw: st.DrawFn,
    root: Object,
    s: Json,
    scope: Scope,
    *,
    complete: bool = True,
    profile: Value = ABSENT,
) -> Json:
    rng = draw(st.randoms(use_true_random=False))
    stripped = strip_secrets(root, s)
    form = rng.randrange(1, 5)
    event(f"patch form {form}")
    if form == 1:
        t = own_layer(root, strip_secrets(root, edit(root, stripped, rng)), scope.layer)
        t = kept_addresses(root, stripped, t)
        return strip_extras(
            _exported(root, t, scope, rng, complete=complete, profile=profile)
        )
    found = _expressible(root, stripped, scope, rng)
    if found is None:
        return _exported(root, stripped, scope, rng, complete=complete, profile=profile)
    doc = found[1]
    if form == 2:
        return doc
    if form == 3:
        return _subset(doc, rng)
    return _with_operations(root, doc, stripped, scope, rng)


type ChoiceCase = tuple[Scope, Json, Json, Json, Json]

_ROUTES = (
    "edge2EdgeRouteAction",
    "edge2DataCenterRouteAction",
    "edge2CloudRouteAction",
)
_LAYOUTS = (
    ("auto", "auto", "direct"),
    ("auto", "auto", "gateway"),
    ("gateway", "gateway", "direct"),
    ("gateway", "gateway", "gateway"),
    ("direct", "auto", "direct"),
    ("gateway", "auto", "gateway"),
    ("auto", "auto", "backhaul"),
    ("gateway", "gateway", "backhaul"),
)
_TAGS = (None, "CS1", "CS3")
_BACKHAULS: tuple[Json, ...] = (
    {"backhaul": {"hubs": ["h1", "h2"]}},
    {"backhaul": {"hubs": ["h2"]}},
    {"backhaul": {"cloud_security_service": "zs"}},
    {"backhaul": {"web_security": "wss"}},
)
_PRIORITIES = ("high", "normal", "low")
_CLASSES = ("realtime", "transactional", "bulk")


_CLOUD_CFG = ("action", "edge2CloudRouteAction", "routeCfg")


def _switches(scope: Scope, held_rule: Value, body: dict[str, Json]) -> bool:
    place = qos_rule_place()
    now = choices.held(place, scope, held_rule).get("network_service")
    return any(
        choices.canonical(place, scope, key) == "network_service" and value != now
        for key, value in body.items()
    )


def _stored_rule(name: str, rng: Chooser) -> dict[str, Json]:
    rule = qos_rule_place()
    action: dict[str, Json] = {
        "routeType": rng.choice(("edge2Any", "edge2Any", "edge2Cloud")),
        "allowConditionalBh": chance(rng, 0.5),
        "userDisableConditionalBh": chance(rng, 0.5),
        "QoS": {
            "type": rng.choice(_CLASSES),
            "txScheduler": {"priority": rng.choice(_PRIORITIES)},
            "rxScheduler": {"priority": rng.choice(_PRIORITIES)},
        },
    }
    tag = rng.choice(_TAGS)
    for route, policy in zip(_ROUTES, rng.choice(_LAYOUTS), strict=True):
        own = rng.choice((*_TAGS, "CS0")) if chance(rng, 0.15) else tag
        action[route] = {"routePolicy": policy, "routeCfg": {}, "linkOuterDscpTag": own}
    if chance(rng, 0.3):
        action["edge2CloudRouteAction"] = {
            **cast("dict[str, Json]", action["edge2CloudRouteAction"]),
            "routeCfg": {"type": "edge", "name": "hub", "bypassGateway": False},
        }
    if chance(rng, 0.125):
        action = _backhauled(action, rng)
    match: dict[str, Json] = {"appid": rng.randrange(0, 9)}
    if chance(rng, 0.0625):
        to, wire = nsd_rule_parts(rng.choice((GW, VE)), rng.choice(("CS0", "CS1")))
        match |= to
        action |= wire
    return templated(rule, EDGE_QOS, {"name": name, "match": match, "action": action})


def _backhauled(action: dict[str, Json], rng: Chooser) -> dict[str, Json]:
    value = rng.choice(_BACKHAULS)
    tag = rng.choice(("CS0", "CS1", "CS3"))
    held = copy_json(action)
    held["routeType"] = "edge2Cloud"
    for route, policy in zip(_ROUTES, ("auto", "auto", "backhaul"), strict=True):
        held[route] = {"routePolicy": policy, "routeCfg": {}, "linkOuterDscpTag": tag}
    cloud = cast("dict[str, Json]", held["edge2CloudRouteAction"])
    cloud["routeCfg"] = route_config(value)
    return held


def _choice_draws(
    scope: Scope, stored: Value, rng: Chooser, *, forced: bool
) -> dict[str, Json]:
    place = qos_rule_place()
    held = choices.held(place, scope, stored)
    drawn: dict[str, Json] = {}
    if "nsd" in held:
        drawn.update(_nsd_draws(held, rng))
        return drawn
    if forced or chance(rng, 0.7):
        drawn["network_service"] = rng.choice(("direct", "multipath"))
    if chance(rng, 0.4):
        drawn["priority"] = rng.choice(_PRIORITIES)
    if chance(rng, 0.4):
        drawn["service_class"] = rng.choice(_CLASSES)
    now = held.get("network_service")
    if isinstance(now, dict) and chance(rng, 0.4):
        drawn["network_service"] = now
    picked = drawn.get("network_service", now)
    takes_it = (isinstance(picked, str) and picked in {"direct", "multipath"}) or (
        is_dict(picked)
        and "cloud_security_service" in cast("dict[str, Json]", picked["backhaul"])
    )
    if takes_it and chance(rng, 0.4):
        drawn["conditional_backhaul"] = chance(rng, 0.5)
    if chance(rng, 0.15):
        drawn["destination"] = _destination(picked, rng)
    return drawn


def _destination(picked: Json, rng: Chooser) -> str:
    if is_dict(picked):
        return "internet"
    if picked == "direct":
        return rng.choice(("any", "internet"))
    return rng.choice(("any", "internet", "edge"))


def _nsd_draws(held: Mapping[str, Json], rng: Chooser) -> dict[str, Json]:
    drawn: dict[str, Json] = {}
    if chance(rng, 0.5):
        drawn["nsd"] = held["nsd"]
    if chance(rng, 0.4):
        drawn["priority"] = rng.choice(_PRIORITIES)
    return drawn


def _stated_choice(body: dict[str, Json], name: str, raw: Json, rng: Chooser) -> None:
    if name in {"nsd", "destination"}:
        match = body.get("match")
        body["match"] = {**(match if is_dict(match) else {}), name: raw}
    else:
        body[_spelled(name, rng)] = raw


def _spelled(name: str, rng: Chooser) -> str:
    place = qos_rule_place()
    spellings = [
        key
        for key in choices.declared(place, EDGE_QOS)
        if choices.canonical(place, EDGE_QOS, key) == name
    ]
    return rng.choice(spellings)


def _chosen_body(
    scope: Scope,
    stored: Value,
    body: dict[str, Json],
    rng: Chooser,
    *,
    forced: bool = False,
) -> tuple[dict[str, Json], dict[str, Json]] | None:
    place = qos_rule_place()
    obj = QOS_RULE
    drawn = _choice_draws(scope, stored, rng, forced=forced)
    if not drawn:
        return None
    rows = choices.declared(place, scope)
    held = choices.held(place, scope, stored)
    with_choices, expanded = dict(body), dict(body)
    for name, raw in drawn.items():
        if name == "nsd":
            _stated_choice(with_choices, name, raw, rng)
            continue
        text = choices.value_text(raw)
        row = rows[name][text]
        for steps, _ in leaf_steps(row.sets):
            with_choices = without(obj, with_choices, steps)
            expanded = without(obj, expanded, steps)
        _stated_choice(with_choices, name, raw, rng)
        if held.get(name) == (raw if is_dict(raw) else text):
            continue
        for steps, value in leaf_steps(row.sets):
            expanded = with_value(obj, expanded, steps, value)
        for steps, value in leaf_steps(row.fills):
            was = held_at(obj, stored, steps)
            if not stated_in(obj, expanded, steps) and (
                was is None or isinstance(was, Absent)
            ):
                expanded = with_value(obj, expanded, steps, value)
    return with_choices, expanded


def _fresh(rng: Chooser) -> dict[str, Json]:
    return {"_op": "add", "match": {"appid": rng.randrange(0, 9)}, **_beside(rng)}


def _beside(rng: Chooser) -> dict[str, Json]:
    body: dict[str, Json] = {}
    if chance(rng, 0.4):
        body["match"] = {"dscp": rng.randrange(0, 60)}
    action: dict[str, Json] = {}
    cloud: dict[str, Json] = {}
    if chance(rng, 0.3):
        cloud["linkOuterDscpTag"] = rng.choice(("CS1", "CS5"))
    if chance(rng, 0.2):
        cloud["linkInnerDscpTag"] = rng.choice(("CS2", "CS6"))
    if cloud:
        action["edge2CloudRouteAction"] = cloud
    if chance(rng, 0.3):
        action["QoS"] = {"txScheduler": {"bandwidthCapPct": rng.randrange(1, 90)}}
    if action:
        body["action"] = action
    return body


@st.composite
def choice_cases(draw: st.DrawFn) -> ChoiceCase:
    rng = draw(st.randoms(use_true_random=False))
    scope = rng.choice((EDGE_QOS, PROFILE_QOS))
    names = [f"Stored {index}" for index in range(rng.randrange(0, 4))]
    rules = [_stored_rule(name, rng) for name in names]
    stored = qos(*rules)
    cleared_rules: list[dict[str, Json]] = []
    items: dict[str, Json] = {}
    expanded_items: dict[str, Json] = {}
    for rule in rules:
        name = rule["name"]
        assert isinstance(name, str)
        found = (
            _chosen_body(scope, rule, _beside(rng), rng) if chance(rng, 0.3) else None
        )
        cleared_rules.append(
            with_value(QOS_RULE, rule, _CLOUD_CFG, {})
            if found is not None and _switches(scope, rule, found[0])
            else rule
        )
        if found is not None:
            items[name], expanded_items[name] = found
    for index in range(rng.randrange(0, 3)):
        found = (
            _chosen_body(scope, ABSENT, _fresh(rng), rng) if chance(rng, 0.3) else None
        )
        if found is not None:
            items[f"Fresh {index}"], expanded_items[f"Fresh {index}"] = found
    if not items:
        found = _chosen_body(scope, ABSENT, _fresh(rng), rng, forced=True)
        assert found is not None
        items["Fresh"], expanded_items["Fresh"] = found
    segment = "Global Segment"
    document: Json = {"segments": {segment: {"rules": items}}}
    expanded: Json = {"segments": {segment: {"rules": expanded_items}}}
    event(f"rules with choices: {len(items)}")
    return scope, stored, document, expanded, qos(*cleared_rules)


@st.composite
def stored_qos(draw: st.DrawFn) -> Json:
    rng = draw(st.randoms(use_true_random=False))
    return qos(*(_stored_rule(f"Stored {i}", rng) for i in range(rng.randrange(1, 4))))


type DocumentCase = tuple[Scope, Json, tuple[Json, ...]]


def _row_field(rng: Chooser, taken: set[str]) -> tuple[tuple[str, ...], Json] | None:
    rows = choices.declared(qos_rule_place(), EDGE_QOS)
    options = [name for name in CHOICE_NAMES if name not in taken]
    if not options:
        return None
    name = rng.choice(options)
    row = rows[name][rng.choice(sorted(rows[name]))]
    return rng.choice(list(leaf_steps(row.sets)))


def _stating(rng: Chooser, scope: Scope, stored: Value) -> dict[str, Json]:
    body = _beside(rng)
    drawn = _choice_draws(scope, stored, rng, forced=False)
    if "nsd" not in drawn and chance(rng, 0.0625):
        drawn = {k: v for k, v in drawn.items() if k in {"priority", "service_class"}}
        drawn["nsd"] = rng.choice((GW.name, VE.name))
    rows = choices.declared(qos_rule_place(), scope)
    for name, raw in drawn.items():
        if name != "nsd":
            for steps, _ in leaf_steps(rows[name][choices.value_text(raw)].sets):
                body = without(QOS_RULE, body, steps)
        _stated_choice(body, name, raw, rng)
    if chance(rng, 0.25):
        found = _row_field(rng, set(drawn))
        if found is not None:
            body = with_value(QOS_RULE, body, found[0], found[1])
    return body


def _profile_segments(stored: Json, profile: Value) -> Json:
    held = profile.get("segments") if is_dict(profile) else None
    if not is_dict(stored) or not is_list(held):
        return stored
    entries = cast("list[dict[str, Any]]", stored["segments"])
    taken = {entry_segment(e) for e in entries}
    names = {e["segment"].get("name") for e in entries}
    for entry in held:
        segment = entry.get("segment") if is_dict(entry) else None
        number = entry_segment(entry)
        if not is_dict(segment) or number is None or number in taken:
            continue
        if segment.get("name") in names:
            continue
        taken.add(number)
        names.add(segment.get("name"))
        entries.append(ui_segment_entry("QOS", segment, layer="edge"))
    return stored


@st.composite
def choice_documents(
    draw: st.DrawFn, count: int, profile: Value = ABSENT
) -> DocumentCase:
    rng = draw(st.randoms(use_true_random=False))
    scope = rng.choice((EDGE_QOS, PROFILE_QOS))
    rules = [_stored_rule(f"Stored {i}", rng) for i in range(rng.randrange(1, 3))]
    stored = qos(*rules)
    if scope.layer == "edge":
        stored = _profile_segments(stored, profile)
    documents_: list[Json] = []
    added = False
    for number in range(count):
        items: dict[str, Json] = {}
        for rule in rules:
            if chance(rng, 0.8):
                items[cast("str", rule["name"])] = _stating(rng, scope, rule)
        if number == 0 and (added := chance(rng, 0.3)):
            items["Fresh"] = {"_op": "add", **_stating(rng, scope, ABSENT)}
        if number > 0 and added and chance(rng, 0.5):
            items["Fresh"] = _stating(rng, scope, ABSENT)
        if not items:
            items[cast("str", rules[0]["name"])] = _stating(rng, scope, rules[0])
        documents_.append({"segments": {"Global Segment": {"rules": items}}})
    return scope, stored, tuple(documents_)


type ThreeWayCase = tuple[Object, Context, Json, Json, Json, bool]


def _stored_read(root: Object, ctx: Context, value: Json) -> Json:
    layer = ctx.scope.layer
    return value if layer is None else stored_sections(root, value, layer, ctx.profile)


def _drifted(root: Object, ctx: Context, now: Json, rng: Chooser) -> Json | None:
    if chance(rng, 0.3):
        return None
    for _ in range(_ATTEMPTS):
        changed = rng.choice(MUTATIONS)(root, now, rng)
        if not isinstance(changed, Absent):
            return _stored_read(root, ctx, strip_secrets(root, changed))
    return None


def _dropped(doc: Json, rng: Chooser, share: float) -> Json:
    if is_dict(doc):
        return {
            key: value if key.startswith("_") else _dropped(value, rng, share)
            for key, value in doc.items()
            if key.startswith("_") or not chance(rng, share)
        }
    if isinstance(doc, list):
        return [_dropped(item, rng, share) for item in doc if not chance(rng, share)]
    return doc


def _reads(root: Object, ctx: Context, document: Json, stored: Json) -> bool:
    try:
        read_document(root, document, stored, ctx=ctx)
    except DocumentError:
        return False
    return True


def _afters(
    before: Json, composed: Json, rng: Chooser, *, dropping: bool
) -> Iterator[tuple[str, Json]]:
    first = 2 if dropping else rng.randrange(3)
    rest = (2, 2) if dropping else (f for f in (0, 1, 2) if f != first)
    for form in (first, *rest):
        match form:
            case 0:
                yield "the before and a patch", composed
            case 1:
                yield (
                    "the before and a patch, parts dropped",
                    _dropped(composed, rng, 0.3),
                )
            case _:
                yield (
                    "the before, parts dropped",
                    _dropped(before, rng, 0.5 if dropping else 0.3),
                )


def _at_keys(doc: Json, keys: tuple[str, ...]) -> Json | None:
    for key in keys:
        if not is_dict(doc) or key not in doc:
            return None
        doc = doc[key]
    return doc


def _put_at(doc: Json, keys: tuple[str, ...], value: Json) -> Json:
    if not keys:
        return value
    assert is_dict(doc)
    return {**doc, keys[0]: _put_at(doc[keys[0]], keys[1:], value)}


def _list_drift(
    root: Object, ctx: Context, after: Json, applied: Json, rng: Chooser
) -> tuple[Json, Json] | None:
    scope = ctx.scope
    names = names_of(root, after, applied, scope)
    found = [
        (path, keys)
        for path, keys in sorted(names.lists.items(), key=lambda pair: str(pair[0]))
        if keys is not None
        and isinstance(given := _at_keys(after, keys), list)
        and given
        and isinstance(held := value_at(root, applied, path, scope=scope), list)
        and held
        and not any(item in held[i + 1 :] for i, item in enumerate(held))
    ]
    if not found:
        return None
    path, keys = rng.choice(found)
    given = cast("list[Json]", _at_keys(after, keys))
    held = cast("list[Json]", value_at(root, applied, path, scope=scope))
    drifted = held[1:] if len(held) == 1 or chance(rng, 0.5) else held[::-1]
    try:
        now = apply(root, [Set(path, held, drifted)], applied, scope)
    except EditError:
        return None
    return _put_at(after, keys, given[:-1]), _stored_read(root, ctx, now)


def _placing(names: list[str], rng: Chooser) -> Json:
    edge = rng.choice(["first", "last", "after", "before"])
    if edge in {"first", "last"}:
        return edge
    return {edge: rng.choice(names)}


def _ordered_documents(
    names: list[str], rng: Chooser
) -> tuple[dict[str, Json], dict[str, Json]]:
    before: dict[str, Json] = {
        name: {"match": {"appid": rng.randrange(9)}} if chance(rng, 0.3) else {}
        for name in names
        if chance(rng, 0.6)
    }
    after = copy_json(before)
    for _ in range(rng.randrange(1, 3)):
        if chance(rng, 0.5):
            body: dict[str, Json] = {"match": {"appid": rng.randrange(9)}}
            if chance(rng, 0.6):
                body["_position"] = _placing(names, rng)
            after[f"New {rng.randrange(3)}"] = body
        else:
            name = rng.choice(names)
            held = after.get(name, {})
            assert is_dict(held)
            after[name] = {**held, "_position": _placing(names, rng)}
    return before, after


def _ordered_drift(
    rules: list[Json], kind: str, gone: str | None, rng: Chooser
) -> list[Json]:
    drifted = copy_json(rules)
    assert isinstance(drifted, list)
    index = rng.randrange(len(drifted))
    match kind:
        case "gone":
            drifted = [r for r in drifted if cast("dict[str, Json]", r)["name"] != gone]
        case "move":
            drifted.insert(0, drifted.pop(index))
        case "delete":
            drifted.pop(index)
        case "add":
            drifted.insert(index, _stored_rule("Drift", rng))
        case _:
            drifted.insert(0, drifted.pop())
    return drifted


def _ordered_case(ctx: Context, rng: Chooser) -> ThreeWayCase | None:
    names = [f"Rule {i}" for i in range(rng.randrange(2, 6))]
    stored = qos(*(_stored_rule(name, rng) for name in names))
    before, after = _ordered_documents(names, rng)
    kind = rng.choice(["move", "delete", "add", "shared", "gone"])
    gone = rng.choice(sorted(before)) if kind == "gone" and before else None
    if gone is not None:
        after.pop(gone, None)
    if kind == "shared":
        name = rng.choice(names)
        for document, edge in ((before, "last"), (after, "first")):
            held = document.get(name, {})
            assert is_dict(held)
            document[name] = {**held, "_position": edge}
    rules = ("segments", "Global Segment", "rules")
    try:
        applied = target(QOS, _nested(rules, before), stored, ctx=ctx)
    except DocumentError:
        return None
    now = copy_json(applied)
    held = cast("Any", applied)["segments"][0]["rules"]
    cast("Any", now)["segments"][0]["rules"] = _ordered_drift(held, kind, gone, rng)
    after_document = _nested(rules, after)
    if not _reads(QOS, ctx, after_document, now):
        return None
    before_document = _nested(rules, before)
    return QOS, ctx, before_document, after_document, now, now != applied


def _nested(keys: tuple[str, ...], value: Json) -> Json:
    for key in reversed(keys):
        value = {key: value}
    return value


@st.composite
def three_way_cases(
    draw: st.DrawFn,
    names: NameLookup | None = None,
    *,
    drifting: bool = True,
    dropping: bool = False,
    complete: bool = True,
) -> ThreeWayCase:
    module = draw(st.sampled_from(LAW_MODULES))
    layer = draw(st.sampled_from(_LAYERS))
    if drifting and not dropping and draw(st.integers(0, 2)) == 0:
        ordered = _ordered_case(
            Context(PROFILE_QOS, names=names),
            draw(st.randoms(use_true_random=False)),
        )
        if ordered is not None:
            event("ordered rules")
            return ordered
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    profile = draw(paired_profiles(root)) if layer == "edge" else ABSENT
    ctx = Context(scope, profile=profile, names=names)
    drawn_s = draw(documents(root, layer, profile=profile))
    s = own_layer(root, strip_secrets(root, drawn_s), layer)
    try:
        before = draw(patches(root, s, scope, complete=complete, profile=profile))
        applied = _stored_read(root, ctx, target(root, before, s, ctx=ctx))
        patch = draw(patches(root, applied, scope, complete=complete, profile=profile))
        composed = compose_held(root, (before, patch), ctx=ctx, stored=s).document
    except DocumentError as error:
        event(f"case refused: {error.rule}")
        return reject()
    rng = draw(st.randoms(use_true_random=False))
    now = _drifted(root, ctx, applied, rng) if drifting else None
    stored = applied if now is None else now
    for form, after in _afters(before, composed, rng, dropping=dropping):
        if _reads(root, ctx, after, stored):
            event(f"after: {form}")
            break
    else:
        event("after: no form reads")
        return reject()
    if drifting and chance(rng, 0.5):
        edited = _list_drift(root, ctx, after, applied, rng)
        if edited is not None and _reads(root, ctx, edited[0], edited[1]):
            event("drift in a list value the after edits")
            after, now = edited
    event("drift" if now is not None else "no drift")
    return root, ctx, before, after, applied if now is None else now, now is not None


OBJECT_LAW_KINDS: Final = (
    "services.dns",
    "services.prefixTag",
    "services.radius",
    "services.tacacs",
    "object_groups.address",
)
OBJECT_LAW_SECRETS: Final = {"a": "s3cret-a", "b": "s3cret-b"}
_OBJECT_NAMES: Final = ("Corp", "Branch", "Lab", "Guest DNS", "corp")
_ADDRESSES: Final = ("10.0.0.1", "10.0.0.2", "192.168.1.1", "172.16.0.9")


@dataclasses.dataclass(frozen=True)
class ObjectCase:
    stored: Mapping[str, tuple[dict[str, Json], ...]]
    document: Json
    provider: str | None


def _object_data(kind: str) -> st.SearchStrategy[Json]:
    if kind == "services.dns":
        dns: st.SearchStrategy[Any] = st.fixed_dictionaries(
            {
                "isPrivate": st.booleans(),
                "ipv4Servers": st.lists(
                    st.sampled_from(_ADDRESSES), min_size=1, max_size=2, unique=True
                ),
            }
        )
        return dns
    if kind == "services.prefixTag":
        return st.just({})
    secret = st.sampled_from(sorted(OBJECT_LAW_SECRETS)).map(lambda k: {"_secret": k})
    server = st.sampled_from(_ADDRESSES)
    if kind == "services.radius":
        primary = st.fixed_dictionaries(
            {"server": server, "port": st.just(1812), "secret": secret}
        )
        radius: st.SearchStrategy[Any] = st.fixed_dictionaries(
            {"type": st.just("Radius"), "primary": primary}
        )
        return radius
    if kind == "services.tacacs":
        servers = st.lists(
            st.fixed_dictionaries({"server": server, "port": st.just(49)}),
            min_size=1,
            max_size=2,
            unique_by=lambda s: s["server"],
        )
        tacacs: st.SearchStrategy[Any] = st.fixed_dictionaries(
            {"type": st.just("Tacacs"), "sharedSecret": secret, "servers": servers}
        )
        return tacacs
    entry = st.fixed_dictionaries(
        {
            "ip": st.sampled_from(_ADDRESSES),
            "mask": st.sampled_from(["255.255.255.0", "255.0.0.0"]),
            "rule_type": st.just("netmask"),
        }
    )
    groups: st.SearchStrategy[Any] = st.lists(
        entry, min_size=1, max_size=3, unique_by=lambda e: e["ip"]
    )
    return groups


def _selectors(kind: str, rows: list[dict[str, Json]]) -> list[str]:
    root = schema_of(OBJECTS_ROOT)
    steps = Path(tuple(FieldStep(s) for s in kind.split(".")))
    items = cast("list[Json]", rows)
    value = stored_objects({kind: items})
    place = Locator(root, value, Scope()).place_at(steps)
    assert place is not None
    return [selector_of(place, items, at, Scope()) for at in range(len(rows))]


def _row_fates(
    draw: st.DrawFn, kind: str, rows: list[dict[str, Json]]
) -> tuple[list[dict[str, Json]], list[dict[str, Json]], list[str]]:
    stated: list[dict[str, Json]] = []
    deleted: list[dict[str, Json]] = []
    omitted: list[str] = []
    for row in rows:
        match draw(st.sampled_from(["keep", "change", "delete", "omit"])):
            case "keep":
                stated.append(row)
            case "change":
                stated.append({**row, "data": draw(_object_data(kind))})
            case "delete":
                deleted.append(row)
            case _:
                omitted.append(cast("str", row["name"]))
    return stated, deleted, omitted


def _drawn_names(draw: st.DrawFn, pool: list[str], most: int) -> list[str]:
    if not pool:
        return []
    return draw(st.lists(st.sampled_from(pool), max_size=most, unique_by=str.casefold))


@st.composite
def object_cases(draw: st.DrawFn) -> ObjectCase:
    stored: dict[str, tuple[dict[str, Json], ...]] = {}
    document: dict[str, dict[str, dict[str, Json]]] = {}
    ends: list[str] = []
    for kind in OBJECT_LAW_KINDS:
        names = _drawn_names(draw, list(_OBJECT_NAMES), 3)
        rows = [{"name": name, "data": draw(_object_data(kind))} for name in names]
        stored[kind] = tuple(rows)
        stated, deleted, omitted = _row_fates(draw, kind, rows)
        kept = {
            cast("str", row["name"]).casefold() for row in rows if row not in deleted
        }
        free = [n for n in _OBJECT_NAMES if n not in names and n.casefold() not in kept]
        added = _drawn_names(draw, free, 2)
        stated.extend(
            {"name": name, "data": draw(_object_data(kind))} for name in added
        )
        entries: dict[str, Json] = {}
        for selector, row in zip(_selectors(kind, stated), stated, strict=True):
            entries[selector] = {"data": row["data"]}
        for selector in _selectors(kind, deleted):
            entries[selector] = {"_op": "delete"}
        if entries:
            head, tail = kind.split(".", 1)
            document.setdefault(head, {})[tail] = entries
        if kind == "services.dns":
            ends = [*(cast("str", row["name"]) for row in stated), *omitted]
    provider = draw(st.none() | st.sampled_from(ends)) if ends else None
    event(f"provider: {'named' if provider else 'none'}")
    return ObjectCase(stored, cast("Json", document), provider)


def _secretless(value: Json) -> Json:
    if is_dict(value):
        return {
            k: _secretless(v)
            for k, v in value.items()
            if not (is_dict(v) and "_secret" in v)
        }
    if is_list(value):
        return [_secretless(v) for v in value]
    return value


@st.composite
def stored_object_rows(
    draw: st.DrawFn, kinds: tuple[str, ...] = OBJECT_LAW_KINDS
) -> Json:
    ids = count(1)
    rows: dict[str, list[Json]] = {}
    for kind in kinds:
        names = _drawn_names(draw, list(_OBJECT_NAMES), 3)
        rows[kind] = [
            {
                "id": (number := next(ids)),
                "logicalId": f"00000000-0000-4000-8000-{number:012d}",
                "name": name,
                "type": OBJECT_KINDS[kind].type_text,
                "data": _secretless(draw(_object_data(kind))),
            }
            for name in names
        ]
    return stored_objects(rows)


def _section_profile_at(
    where: Path, before: Locator, after: Locator, ctx: Context
) -> Value:
    profile = ctx.profile
    parent = root_place(before.root)
    path = parent.path
    for step in where.steps:
        path = path.child(step)
        item = before.value_at(path)
        if isinstance(item, Absent):
            item = after.value_at(path)
        profile = layers.counterpart(
            parent, profile, step, None if isinstance(item, Absent) else item, ctx.scope
        )
        if isinstance(profile, Absent) or path == where:
            return profile
        chosen = before.place_at(path) or after.place_at(path)
        if chosen is None:
            return ABSENT
        parent = chosen
    return profile


def _section_effect(
    held: StatedPlaces, here: Place, locators: tuple[Locator, Locator], ctx: Context
) -> tuple[Value, Value] | None:
    before, after = locators
    field, path = here.field, here.path
    if field is None or not layers.inherits_here(field, ctx.scope):
        return None
    old, new = before.value_at(path), after.value_at(path)
    was_local = layers.is_local(field, old)
    if was_local == layers.is_local(field, new):
        return None
    key = layers.flag_key(field)
    if key is None:
        stated = isinstance(old, Absent) and path in held.created
    else:
        flag = path.child(FieldStep(key))
        stated = flag in held.false_flags if was_local else held.says(flag)
    if not stated:
        return None
    profile = _section_profile_at(path, before, after, ctx)
    if was_local and key is not None:
        expected = layers.inherit(field, old, profile)
        if (isinstance(expected, Absent) and not isinstance(new, Absent)) or (
            is_dict(expected) and not (is_dict(new) and new.get(key) is False)
        ):
            return None
        return old, expected
    base = layers.localize_base(here, old, profile, ctx.scope)
    return None if isinstance(base, Absent) else (old, layers.make_local(field, base))


def _exact_fills(
    path: Path, default: Json, actual: Value
) -> Iterator[tuple[Path, Json]]:
    if is_dict(default) and default and is_dict(actual):
        for key, value in default.items():
            yield from _exact_fills(
                path.child(FieldStep(key)), value, actual.get(key, ABSENT)
            )
    elif same_json(default, actual):
        yield path, default


def _same_section_edit(edit: Edit, expected: Edit) -> bool:
    if edit.path != expected.path:
        return False
    match edit, expected:
        case (Set(before=old, after=new), Set(before=held, after=wanted)) | (
            Replace(before=old, after=new),
            Replace(before=held, after=wanted),
        ):
            return same_json(old, held) and same_json(new, wanted)
        case Add(item=item, after=anchor), Add(item=wanted, after=expected_anchor):
            return anchor == expected_anchor and same_json(item, wanted)
        case Remove(item=item), Remove(item=wanted):
            return same_json(item, wanted)
        case Move(after=anchor), Move(after=expected_anchor):
            return anchor == expected_anchor
        case _:
            return False


def follows_section_transition(
    held: StatedPlaces, edit: Edit, before: Locator, after: Locator, ctx: Context
) -> bool:
    if ctx.scope.layer != "edge":
        return False
    steps = edit.path.steps
    places = {Path(steps[:end]) for end in range(1, len(steps) + 1)}
    built = (
        isinstance(edit, Set)
        and isinstance(edit.before, Absent)
        and is_dict(edit.after)
    )
    if built:
        places.update(
            path for path in held.created if path.steps[: len(steps)] == steps
        )
        places.update(
            Path(path.steps[:-1])
            for path in held.places | held.consequences
            if len(path.steps) > len(steps) + 1 and path.steps[: len(steps)] == steps
        )
    fills: dict[Path, Json] = {}
    for path in places:
        here = after.place_at(path) or before.place_at(path)
        effect = (
            None if here is None else _section_effect(held, here, (before, after), ctx)
        )
        if here is None or effect is None:
            continue
        old, expected = effect
        consequences = (
            (Set(path, old, expected),)
            if isinstance(old, Absent) or isinstance(expected, Absent)
            else diff_at(here, old, expected, ctx.scope)
        )
        if any(_same_section_edit(edit, baseline) for baseline in consequences):
            return True
        if built and isinstance(old, Absent) and not isinstance(expected, Absent):
            fills.update(_exact_fills(path, expected, after.value_at(path)))
    return bool(fills) and dataclasses.replace(
        held, fills={**held.fills, **fills}
    ).holds(edit)


@dataclasses.dataclass(frozen=True)
class ComposedEdge:
    model: str
    profile: dict[str, Any]
    edge: dict[str, Any]
    firewall: dict[str, Any]
    document: dict[str, Any]
    wanted_ntp: dict[str, Any]


@st.composite
def composed_edges(draw: st.DrawFn, *, local_ntp: bool | None = None) -> ComposedEdge:
    model = draw(st.sampled_from(("edge540", "edge610")))
    family = block_key(model)
    inventory = ports(family)
    wan, guest_port = draw(
        st.permutations(
            [
                p.name
                for p in inventory
                if p.name.startswith("GE") and p.mode == "ROUTED"
            ]
        )
    )[:2]
    access = draw(
        st.sampled_from(
            [p.name for p in inventory if p.type == "wired" and p.mode == "SWITCHED"]
        )
    )
    global_segment, guest = segment_descriptors(draw(st.randoms()), 1)
    vlan = draw(st.integers(2, 4094))
    area = draw(st.integers(1, 255) | st.ip_addresses(v=4).map(str))
    local = f"192.0.2.{draw(st.integers(2, 200))}"
    network = {
        "name": "branch",
        "vlanId": vlan,
        "segmentId": 0,
        "cidrIp": local,
        "cidrPrefix": 24,
        "interfaces": [access],
    }
    block = {
        "routedInterfaces": [
            {
                "name": wan,
                "segmentId": 0,
                "wanOverlay": "AUTO_DISCOVERED",
                "ospf": {"enabled": True, "area": [area]},
            },
            {
                "name": guest_port,
                "segmentId": guest["segmentId"],
                "wanOverlay": "DISABLED",
            },
        ],
        "lan": {
            "interfaces": [
                {
                    "name": access,
                    "type": "wired",
                    "portMode": "access",
                    "vlanIds": [vlan],
                }
            ]
        },
    }
    profile: dict[str, Any] = {
        "models": {family: block},
        "lan": {
            "networks": [
                network,
                {"name": "profile-only", "vlanId": 1, "segmentId": 0, "interfaces": []},
            ]
        },
        "segments": [
            {
                "segment": global_segment,
                "ospf": {"enabled": True, "areas": [{"id": area}]},
            },
            {"segment": guest},
        ],
        "ntp": {
            "enabled": True,
            "override": True,
            "servers": [{"server": "profile.example"}],
        },
        "ntpServer": {
            "override": True,
            "enabled": False,
            "authentication": "NONE",
            "keys": [],
        },
    }
    edge: dict[str, Any] = {
        "lan": {"interfaces": []},
        "routedInterfaces": [
            {"name": wan, "override": False},
            {"name": guest_port, "override": False},
        ],
        "ha": {"enabled": True, "interface": access, "vmacoverride": False},
        "segments": [
            {
                "segment": global_segment,
                "bfd": {
                    "enabled": True,
                    "rules": [
                        {
                            "localAddress": local,
                            "peerAddress": "192.0.2.201",
                            "multiHop": False,
                        }
                    ],
                },
                "routes": {
                    "static": [
                        {
                            "destination": "198.51.100.0",
                            "cidrPrefix": "24",
                            "netmask": "255.255.255.0",
                            "gateway": "192.0.2.1",
                            "wanInterface": "",
                        }
                    ]
                },
            },
            {"segment": guest},
        ],
    }
    if local_ntp is None:
        local_ntp = draw(st.booleans())
    if local_ntp:
        edge["ntp"] = {**profile["ntp"], "servers": [{"server": "edge.example"}]}
        edge["ntpServer"] = dict(profile["ntpServer"])
        edge["lan"]["networks"] = [{**network, "name": "branch-local"}]
    rule = {
        "name": "guest",
        "match": {"sInterface": guest_port},
        "action": {"allow_or_deny": "allow"},
    }
    firewall = {
        "inbound": [
            {"name": "publish", "action": {"type": "one_to_one_nat", "interface": wan}}
        ],
        "segments": [
            {"segment": global_segment, "outbound": []},
            {"segment": guest, "outbound": [rule]},
        ],
    }
    ntp_edit: dict[str, Any] = {"enabled": False}
    if draw(st.booleans()):
        ntp_edit["servers"] = [
            {"server": f"time-{number}.example"}
            for number in draw(
                st.lists(st.integers(1, 99), min_size=1, max_size=3, unique=True)
            )
        ]
    wanted = {**edge.get("ntp", profile["ntp"]), **ntp_edit}
    return ComposedEdge(model, profile, edge, firewall, {"ntp": ntp_edit}, wanted)
