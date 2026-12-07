import functools
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from typing import cast

from pyvelo.engine import choices, layers
from pyvelo.engine.diff import (
    Edit,
    Remove,
    Replace,
    apply_shared,
    diff_at,
    differs,
    longest_run,
)
from pyvelo.engine.grammar import (
    entry_statement,
    entry_step,
    exactly,
    is_exact,
    list_object_arm,
    parse,
    parse_at,
    pinned,
    selector_at,
    selector_step,
    unmodeled,
    unparse,
    writable_selector,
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
from pyvelo.engine.normalize import (
    default_of,
    fixed_record,
    identity_id_field,
    is_owned,
    own_order,
    strip_owned,
)
from pyvelo.engine.owned import nest, step_name
from pyvelo.engine.pairing import (
    ListKeys,
    held_key,
    index_of,
    item_step,
    key_fields,
    key_of,
    pair_document,
    pair_items,
    place_at,
    value_at,
)
from pyvelo.engine.parsed import (
    Entries,
    EntryStatement,
    Fields,
    Given,
    Items,
    ItemStatement,
    Null,
    Parsed,
    Position,
    Refused,
    Stated,
    Statement,
)
from pyvelo.engine.paths import (
    AtStep,
    ItemStep,
    Path,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    kind_change,
    object_children,
    root_place,
)
from pyvelo.engine.places import variant as place_variant
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    ByValue,
    Field,
    Keyed,
    List,
    Map,
    Object,
    Positional,
    Union,
    Whole,
    node_objects,
    section_flag,
)
from pyvelo.engine.templates import (
    as_moved,
    changes,
    dropped_family_key,
    is_other_family_key,
    refuse_family_keys,
)
from pyvelo.engine.text import key_text


def _stripped(place: Place, value: Json, scope: Scope) -> Json:
    return layers.without_markers(place, strip_owned(place, value, scope))


def _refused(path: Path, kind: str) -> DocumentError:
    return DocumentError(path, "not_expressible", {"kind": kind})


def removal(child: Place, scope: Scope) -> Json:
    named = child.field
    if named is None:
        raise _refused(child.path, "a_stored_key_the_model_does_not_know")
    reset = layers.removal_reset(named, child.path)
    if not isinstance(reset, Absent):
        return reset
    reading = layers.null_reads_as(named, scope, child.path)
    if reading in {"inherit", "remove"}:
        return None
    default = default_of(named, scope)
    if not isinstance(default, Absent):
        return copy_json(default)
    if reading != "remove":
        raise _refused(
            child.path, "a_removed_field_with_no_default_and_no_absent_reading"
        )
    return None


def _identity_attrs(place: Place, item_at: Place, item: Json) -> list[str]:
    node = place.node
    attrs: list[str] = []
    if isinstance(node, List) and isinstance(node.identity, Keyed):
        attrs.extend(node.identity.key)
        if node.identity.alt is not None:
            attrs.append(node.identity.alt)
    chosen = place_variant(item_at, item)
    if chosen is not None and isinstance(chosen.node, Object):
        id_field = identity_id_field(chosen.node)
        if id_field is not None:
            attrs.append(id_field.attr)
    return attrs


def _put_attr(place: Place, item: Json, dotted: str, out: dict[str, Json]) -> None:
    here, value, holder = place, item, out
    attrs = dotted.split(".")
    for depth, attr in enumerate(attrs):
        chosen = place_variant(here, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            return
        named = next((f for f in chosen.node.fields if f.attr == attr), None)
        key = None if named is None else named.held_key(value)
        if named is None or key is None:
            return
        if depth == len(attrs) - 1:
            holder[key] = copy_json(value[key])
            return
        below = holder.setdefault(key, {})
        if not is_dict(below):
            return
        here, value, holder = field_place(chosen, named), value[key], below


def _merged(base: dict[str, Json], over: dict[str, Json]) -> dict[str, Json]:
    result = dict(base)
    for key, value in over.items():
        held = result.get(key)
        result[key] = (
            _merged(held, value) if is_dict(held) and is_dict(value) else value
        )
    return result


def _without_held_unknown(
    place: Place, stored: Json, edited: Json, body: dict[str, Json]
) -> dict[str, Json]:
    was, now = place_variant(place, stored), place_variant(place, edited)
    if (
        not is_dict(stored)
        or was is None
        or now is None
        or not isinstance(now.node, Object)
        or was.node != now.node
    ):
        return body
    return {
        key: value
        for key, value in body.items()
        if now.node.by_key(key) is not None
        or not same_json(stored.get(key, ABSENT), value)
    }


type _Keys = tuple[list[Json], Callable[[], ListKeys]]


@dataclass(frozen=True, slots=True)
class _Writer:
    scope: Scope

    def changed(self, place: Place, a: Json, b: Json, *, exact: bool) -> bool:
        return differs(place, a, b, self.scope, "exact" if exact else "vco")

    def whole(self, place: Place, value: Json) -> Statement:
        return parse_at(place, _stripped(place, value, self.scope), self.scope)

    def built(self, place: Place, value: Json) -> Statement:
        out = _stripped(place, value, self.scope)
        if layers.fills(place, out, self.scope):
            raise _refused(
                place.path, "a_built_object_that_lacks_a_default_the_reading_fills"
            )
        parsed = parse_at(place, out, self.scope)
        if isinstance(parsed, Fields) and place.field is None:
            return self.choosing(place, ABSENT, out, parsed)
        return parsed

    def choosing(
        self, place: Place, before: Value, after: Json, fields: Fields
    ) -> Fields:
        giving = choices.written(place, self.scope, before, after)
        return choices.give(place, fields, giving) if giving.picks else fields

    def at(self, place: Place, items: list[Json], index: int) -> Place:
        return item_place(place, item_step(place, items, index, self.scope))

    def keyed_at(
        self, place: Place, keys: ListKeys, items: list[Json], i: int
    ) -> Place:
        return item_place(place, keys.step(items, i))

    def value(
        self, place: Place, a: Json, b: Json, *, exact: bool = False
    ) -> Statement | Absent:
        if not self.changed(place, a, b, exact=exact):
            return ABSENT
        if isinstance(place.node, Union):
            return self.union(place, a, b, exact=exact)
        return self.within(place, a, b, exact=exact)

    def union(self, place: Place, a: Json, b: Json, *, exact: bool) -> Statement:
        node = cast("Union", place.node)
        was, now = place_variant(place, a), place_variant(place, b)
        if was is None or now is None:
            return self.whole(place, b)
        if not (isinstance(was.node, Object) and isinstance(now.node, Object)):
            if was.node == now.node:
                return self.within(now, a, b, exact=exact)
            written = self.whole(now, b)
            if (
                isinstance(was.node, List)
                and now.node is list_object_arm(node)
                and isinstance(written, Fields)
                and not written.stated
            ):
                written = replace(written, exact=True)
            return written
        if not is_dict(a) or not is_dict(b):
            return self.whole(now, b)
        if was.node != now.node:
            out = self.rebuilt(was, now, a, b)
            picked = (
                kind_change(place, out, a)
                if node.tag is None
                else place_variant(place, {**a, **out})
            )
            if picked is None or picked.node != now.node:
                raise _refused(
                    place.path, "a_change_of_variant_the_stored_keys_do_not_state"
                )
            return parse_at(now, out, self.scope)
        replaced = any(
            isinstance(e, Replace) and e.path == place.path
            for e in diff_at(place, a, b, self.scope)
        )
        return self.object(was, a, b, exact=exact or replaced)

    def rebuilt(
        self, was: Place, now: Place, a: dict[str, Json], b: dict[str, Json]
    ) -> dict[str, Json]:
        out = cast("dict[str, Json]", _stripped(now, b, self.scope))
        before, after = cast("Object", was.node), cast("Object", now.node)
        stated = {f.wire for key in b if (f := after.by_key(key)) is not None}
        for key in a:
            then, new = before.by_key(key), after.by_key(key)
            if then is None or new is None or then.wire != new.wire:
                continue
            child = field_place(now, new)
            if (
                new.wire not in stated
                and not is_owned(child, self.scope)
                and not layers.is_marker(new)
            ):
                out[new.wire] = removal(child, self.scope)
        return out

    def within(self, place: Place, a: Json, b: Json, *, exact: bool) -> Statement:
        node = place.node
        if isinstance(node, Object) and is_dict(a) and is_dict(b):
            return self.object(place, a, b, exact=exact)
        if isinstance(node, List) and is_list(a) and is_list(b):
            return self.in_list(place, node, a, b)
        if isinstance(node, Map) and is_dict(a) and is_dict(b):
            return self.in_map(place, node, a, b, exact=exact)
        return self.whole(place, b)

    def object(
        self, place: Place, a: dict[str, Json], b: dict[str, Json], *, exact: bool
    ) -> Fields:
        stated: list[Stated | Refused] = []
        held, a = a, as_moved(place, self.scope, a, b)
        dropped = dropped_family_key(place, self.scope, a, b)
        if dropped is not None:
            raise dropped
        refuse_family_keys(place, self.scope, b, held, changes(a, b))
        keys: dict[str, Json] = dict.fromkeys([*b, *(k for k in a if k not in b)])
        for key, child in object_children(place, keys):
            if is_owned(child, self.scope) or (
                child.field is not None and layers.is_marker(child.field)
            ):
                continue
            self.refuse_fixed(
                place, key, child, a.get(key, ABSENT), b.get(key, ABSENT), exact=exact
            )
            try:
                found = self.field(
                    place,
                    key,
                    child,
                    a.get(key, ABSENT),
                    b.get(key, ABSENT),
                    exact=exact,
                )
            except DocumentError as error:
                if (
                    error.rule != "not_expressible"
                    or error.path != child.path
                    or key in b
                ):
                    raise
                return self.exactly(place, held, b, error)
            if isinstance(found, Absent):
                continue
            if child.field is not None:
                stated.append(Stated(key, child.field, found))
            else:
                stated.append(unmodeled(key, unparse(found)))
        return self.choosing(place, held, b, Fields(place.path, tuple(stated)))

    def refuse_fixed(  # noqa: PLR0913 (the field's place, key and both values)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Value,
        *,
        exact: bool,
    ) -> None:
        if (
            fixed_record(child.field) is not None
            and not isinstance(before, Absent)
            and self.changed(
                place,
                {key: before},
                {} if isinstance(after, Absent) else {key: after},
                exact=exact,
            )
        ):
            raise _refused(child.path, "a_changed_value_fixed_once_stored")

    def exactly(
        self,
        place: Place,
        a: dict[str, Json],
        b: dict[str, Json],
        error: DocumentError,
    ) -> Fields:
        """The object stated exactly, where a key it drops has no other form."""
        obj = cast("Object", place.node)
        kept = {k: v for k, v in a.items() if obj.by_key(k) is None}
        if (
            place.field is None
            or layers.inherits_here(place.field, self.scope)
            or any(k not in b or not same_json(b[k], v) for k, v in kept.items())
        ):
            raise error
        found = exactly(parse_at(place, _stripped(place, b, self.scope), self.scope))
        declared = Place(place.path, place.field.node, place.field)
        if not isinstance(found, Fields) or not is_exact(
            parse_at(declared, unparse(found), self.scope)
        ):
            raise error
        return found

    def field(  # noqa: PLR0913 (the field's place, key and both values)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Value,
        *,
        exact: bool,
    ) -> Statement | Absent:
        named = child.field
        inherits = named is not None and layers.inherits_here(named, self.scope)
        if isinstance(after, Absent):
            return self.removed(place, key, child, before, exact=exact)
        if inherits:
            return self.inheritable(place, key, child, before, after, exact=exact)
        if isinstance(before, Absent):
            if not self.changed(place, {}, {key: after}, exact=exact):
                return ABSENT
            return self.built(child, after)
        return self.value(child, before, after, exact=exact)

    def removed(
        self, place: Place, key: str, child: Place, before: Value, *, exact: bool
    ) -> Statement | Absent:
        if isinstance(before, Absent) or not self.changed(
            place, {key: before}, {}, exact=exact
        ):
            return ABSENT
        removed = removal(child, self.scope)
        if is_dict(before) and is_dict(removed):
            found = self.value(child, before, removed, exact=exact)
            if not isinstance(found, Absent):
                return found
        return parse_at(child, removed, self.scope)

    def inheritable(  # noqa: PLR0913 (as field)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Json,
        *,
        exact: bool,
    ) -> Statement | Absent:
        named = cast("Field", child.field)
        was = {} if isinstance(before, Absent) else {key: before}
        if not self.changed(place, was, {key: after}, exact=exact):
            return ABSENT
        local = layers.is_local(named, before)
        if not layers.is_local(named, after):
            declaration = section_flag(named)
            back = (
                layers.inherit(named, before, after)
                if local and declaration is not None and declaration.keep
                else before
            )
            if is_dict(back):
                found = self.kept_change(child, back, after, exact=exact)
                if not isinstance(found, Absent):
                    return found
            if local:
                return Null(
                    child.path, layers.null_reads_as(named, self.scope, child.path)
                )
        if local and not isinstance(before, Absent):
            return self.value(child, before, after, exact=exact)
        # Only a retained edge copy gives the writer a known base for takeover.
        # A matched profile may differ from every field of the display default.
        base = layers.localize_base(child, before, None, self.scope)
        if is_dict(base) and is_dict(after):
            found = self.value(child, base, after, exact=exact)
            if not isinstance(found, Absent):
                return found
        return self.whole(child, after)

    def kept_change(
        self, place: Place, before: dict[str, Json], after: Json, *, exact: bool
    ) -> Statement | Absent:
        key = None if place.field is None else layers.flag_key(place.field)
        kept = layers.kept_into(place, before, after)
        if (
            key is None
            or not is_dict(kept)
            or not layers.holds_as(place, kept, after, self.scope)
        ):
            return ABSENT
        return self.inheriting_kept(place, before, kept, key, exact=exact)

    def inheriting_kept(
        self, place: Place, before: Json, after: Json, key: str, *, exact: bool
    ) -> Statement | Absent:
        found = self.value(place, before, after, exact=exact)
        chosen = place_variant(place, after)
        if (
            not isinstance(found, Fields)
            or chosen is None
            or not isinstance(chosen.node, Object)
        ):
            return found
        flag = chosen.node.by_key(key)
        if flag is None:
            return found
        at = field_place(chosen, flag)
        stated = tuple(
            entry
            for entry in found.stated
            if not isinstance(entry, Stated) or entry.field != flag
        )
        return Fields(
            found.path,
            (Stated(key, flag, Given(at.path, value=False)), *stated),
            found.exact,
        )

    def in_list(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> Statement:
        if isinstance(node.identity, Whole) or not node_objects(node.item):
            return parse_at(place, copy_json(b), self.scope)
        if isinstance(node.identity, Keyed):
            ops = self.items(place, node, a, b)
            if ops is not None:
                return ops
        return self.list_value(place, node, a, b)

    def added(self, place: Place, stored: _Keys, given: _Keys, j: int) -> str | None:
        (a, keys_a), (b, keys_b) = stored, given
        chains = key_fields(place)
        key = key_of(place, b[j], self.scope)
        if chains is None or key is None:
            return None
        item_at = item_place(place, AtStep(j))
        for chain in chains:
            here = item_at
            for named in chain:
                here = field_place(here, named)
            if is_owned(here, self.scope):
                return None
        held = held_key(place, b[j])
        text = key_text(key if held is None else held)
        if (
            not writable_selector(place, text)
            or keys_b().selection(b, text).positions != (j,)
            or keys_a().selection(a, text).positions
            or keys_a().holding(a, key, by_alt=True)
        ):
            return None
        return text

    def item_body(
        self, place: Place, item: Json, j: int, stored: tuple[Place, Json] | None
    ) -> Statement:
        if stored is None:
            return self.built(item_place(place, AtStep(j)), item)
        here, held = stored
        inner = self.value(here, held, item)
        return Fields(here.path, ()) if isinstance(inner, Absent) else inner

    def items(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> Items | None:
        matching = pair_items(place, a, b, self.scope)
        if matching.whole:
            return None
        paired = {j: i for i, j in matching.pairs}
        texts: dict[int, str] = {}
        keys_a = functools.cache(lambda: ListKeys(place, a, self.scope))
        keys_b = functools.cache(lambda: ListKeys(place, b, self.scope))
        for j in matching.only_b:
            text = self.added(place, (a, keys_a), (b, keys_b), j)
            if text is None or layers.holds_flags(item_place(place, AtStep(j)), b[j]):
                return None
            texts[j] = text
        keys = keys_a()
        for j, i in paired.items():
            texts[j] = keys.selector(a, i)
        at = Place(place.path, node, place.field)
        ops: list[ItemStatement | Refused] = [
            ItemStatement(
                place.path.child(selector_step(t)),
                selector_at(at, t),
                "delete",
                None,
                None,
            )
            for t in (keys.selector(a, i) for i in matching.only_a)
        ]
        ordered = own_order(place)
        staying = (
            set()
            if ordered
            else longest_run([paired[j] for j in range(len(b)) if j in paired])
        )
        for j, item in enumerate(b):
            i = paired.get(j)
            stored = None if i is None else (self.keyed_at(place, keys, a, i), a[i])
            body = self.item_body(place, item, j, stored)
            shown = unparse(body)
            if not is_dict(shown):
                return None
            where = None
            if not ordered and (i is None or i not in staying):
                where = (
                    Position("after", selector_at(at, texts[j - 1]))
                    if j
                    else Position("first", None)
                )
            if i is None or shown or where is not None:
                step = selector_step(texts[j])
                ops.append(
                    ItemStatement(
                        place.path.child(step),
                        selector_at(at, texts[j]),
                        "merge",
                        body,
                        where,
                    )
                )
        return Items(place.path, node, tuple(ops))

    def list_value(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> Statement:
        bodies = [
            _stripped(item_place(place, AtStep(j)), item, self.scope)
            for j, item in enumerate(b)
        ]
        if isinstance(node.identity, ByValue):
            return parse_at(place, bodies, self.scope)
        pairs = pair_document(place, a, b, self.scope).pairs
        paired = {j for _, j in pairs}
        for j in range(len(b)):
            if j not in paired:
                self.built(item_place(place, AtStep(j)), b[j])
        for _, j in pair_document(place, a, bodies, self.scope).pairs:
            if j not in paired:
                raise _refused(
                    self.at(place, b, j).path,
                    "an_item_that_pairs_differently_once_server_owned_values_are_dropped",
                )
        keys = ListKeys(place, a, self.scope)
        for i, j in pairs:
            inner = self.value(self.keyed_at(place, keys, a, i), a[i], b[j])
            shown = {} if isinstance(inner, Absent) else unparse(inner)
            if not is_dict(shown):
                continue
            item_at = item_place(place, AtStep(j))
            held = bodies[j]
            if isinstance(node.identity, Positional) and is_dict(held):
                held = _without_held_unknown(item_at, a[i], b[j], held)
                bodies[j] = _merged(held, shown)
                continue
            identity: dict[str, Json] = {}
            for attr in _identity_attrs(place, item_at, b[j]):
                _put_attr(item_at, b[j], attr, identity)
            bodies[j] = _merged(identity, shown)
        return parse_at(place, bodies, self.scope)

    def in_map(
        self,
        place: Place,
        node: Map,
        a: dict[str, Json],
        b: dict[str, Json],
        *,
        exact: bool,
    ) -> Statement:
        if not node_objects(node.value):
            return parse_at(place, copy_json(b), self.scope)
        entries: list[EntryStatement | Refused] = []
        for key in [*b, *(k for k in a if k not in b)]:
            child = entry_place(place, key)
            at = place.path.child(entry_step(node, key))
            if key not in b:
                entries.append(EntryStatement(at, key, "delete", None))
                continue
            if b[key] is None:
                raise _refused(child.path, "a_map_entry_set_to_null")
            found = (
                self.built(child, b[key])
                if key not in a
                else self.value(child, a[key], b[key], exact=exact)
            )
            if isinstance(found, Absent):
                continue
            entries.append(entry_statement(node, key, found, place.path))
        return Entries(place.path, node, tuple(entries))


def written_field(
    parent: Place, child: Place, before: Value, after: Value, scope: Scope
) -> Statement | Absent:
    """The statement a document gives *child* changed from *before* to *after*."""
    named, writer = cast("Field", child.field), _Writer(scope)
    writer.refuse_fixed(parent, named.wire, child, before, after, exact=False)
    return writer.field(parent, named.wire, child, before, after, exact=False)


def written_value(
    place: Place, before: Json, after: Json, scope: Scope
) -> Statement | Absent:
    """The statement a document gives *place* changed from *before* to *after*."""
    return _Writer(scope).value(place, before, after)


def _pin_slot(
    document: Json, pin: Path, index_of_item: Callable[[Path, ItemStep], int | None]
) -> tuple[dict[str, Json], Path] | None:
    here = document
    for at, step in enumerate(pin.steps):
        if is_dict(here):
            key = step_name(step)
            if at == len(pin.steps) - 1 or key not in here:
                return here, Path(pin.steps[at:])
            here = here[key]
        elif is_list(here):
            index = step.index if isinstance(step, AtStep) else None
            if isinstance(step, ItemStep):
                index = index_of_item(Path(pin.steps[:at]), step)
            if index is None or not 0 <= index < len(here):
                raise _refused(pin, "a_pin_the_document_cannot_state")
            here = here[index]
        else:
            return None
    return None


def _pin_value(
    root: Object, stored: Json, after: Json, path: Path, scope: Scope
) -> Json | Absent:
    found = place_at(root, after, path, scope=scope) or place_at(
        root, stored, path, scope=scope
    )
    if found is None:
        return ABSENT
    place, value = found
    if isinstance(value, Absent) and place.field is not None:
        value = default_of(place.field, scope)
    return value if isinstance(value, Absent) else layers.without_markers(place, value)


def within(path: Path, outer: Path) -> bool:
    """Whether *path* is *outer* or a path below it."""
    return path.steps[: len(outer.steps)] == outer.steps


def _kept(
    pins: Sequence[Path], edits: Sequence[Edit], still_held: Callable[[Path], bool]
) -> list[Path]:
    removed = [
        e.path
        for e in edits
        if isinstance(e, Remove)
        and not (isinstance(e.path.steps[-1], ItemStep) and still_held(e.path))
    ]
    return [
        pin
        for pin in dict.fromkeys(pins)
        if not any(within(pin, gone) for gone in removed)
        and not any(other != pin and within(pin, other) for other in pins)
    ]


def _pinned(
    document: Json,
    pins: Sequence[Path],
    read: Callable[[Path], Json | Absent],
    index_of_item: Callable[[Path, ItemStep], int | None],
) -> Json:
    for pin in sorted(pins, key=lambda p: -len(p.steps)):
        if not pin.steps:
            raise _refused(pin, "a_pin_at_the_root")
        slot = _pin_slot(document, pin, index_of_item)
        if slot is not None:
            parent, tail = slot
            key = step_name(tail.steps[0])
            if len(tail.steps) == 1 and key in parent:
                parent[key] = pinned(parent[key])
                continue
        value = read(pin)
        if isinstance(value, Absent):
            raise _refused(pin, "a_pin_with_no_value")
        wrapper = pinned(copy_json(value))
        if slot is None:
            document = _merged_json(document, nest(pin, wrapper))
        else:
            parent, tail = slot
            parent.update(_merged_json(parent, nest(tail, wrapper)))
    return document


def _merged_json(base: Json, over: Json) -> dict[str, Json]:
    if not is_dict(base) or not is_dict(over):
        raise _refused(Path(), "a_pin_the_document_cannot_state")
    return _merged(base, over)


def document_parsed(
    root: Object,
    edits: Sequence[Edit],
    stored: Json,
    scope: Scope,
    pins: Sequence[Path] = (),
) -> Parsed:
    base = copy_json(stored)
    after = apply_shared(root, edits, base, scope)
    written = _Writer(scope).value(root_place(root), base, after)
    if isinstance(written, Absent):
        written = Fields(Path(), ())
    if not isinstance(written, Fields):
        raise _refused(Path(), "a_document_that_is_not_an_object")
    shown = unparse(written)
    if pins:
        after_at = functools.partial(value_at, root, after, scope=scope)

        def index_of_item(path: Path, step: ItemStep) -> int | None:
            held = place_at(root, after, path, scope=scope)
            if held is None or not is_list(held[1]):
                return None
            return index_of(held[0], held[1], step.key, scope)

        shown = _pinned(
            shown,
            [
                pin
                for pin in _kept(
                    pins,
                    edits,
                    lambda path: place_at(root, after, path, scope=scope) is not None,
                )
                if not (
                    isinstance(after_at(pin), Absent)
                    and is_other_family_key(pin, scope, after_at)
                )
            ],
            lambda pin: _pin_value(root, base, after, pin, scope),
            index_of_item,
        )
    return parse(root, shown, scope)


def document(
    root: Object,
    edits: Sequence[Edit],
    stored: Json,
    scope: Scope,
    pins: Sequence[Path] = (),
) -> Json:
    return unparse(document_parsed(root, edits, stored, scope, pins))
