from collections.abc import Sequence
from dataclasses import dataclass
from typing import cast

from pyvelo.engine import layers
from pyvelo.engine.diff import (
    Edit,
    Replace,
    apply,
    diff_at,
    longest_run,
)
from pyvelo.engine.grammar import NEW, OP, POSITION, node_objects
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
)
from pyvelo.engine.normalize import (
    default_of,
    is_owned,
    new_item_id_field,
    own_order,
    strip_owned,
)
from pyvelo.engine.pairing import (
    holding,
    item_step,
    key_fields,
    key_of,
    pair_document,
    pair_items,
    select,
    selection,
    selector_of,
    written_key,
)
from pyvelo.engine.paths import (
    AtStep,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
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
    Union,
    Whole,
)
from pyvelo.engine.text import key_text


def _removal(child: Place, scope: Scope) -> Json:
    named = child.field
    if named is None:
        raise DocumentError(child.path, "not_expressible")
    reading = layers.null_reads_as(named, scope)
    if reading == "inherit":
        return None
    default = default_of(named, scope)
    if not isinstance(default, Absent):
        return copy_json(default)
    if reading != "remove":
        raise DocumentError(child.path, "not_expressible")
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
        id_field = new_item_id_field(chosen.node)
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


@dataclass(frozen=True, slots=True)
class _Writer:
    scope: Scope

    def changed(self, place: Place, a: Json, b: Json, *, exact: bool) -> bool:
        return bool(diff_at(place, a, b, self.scope, "exact" if exact else "vco"))

    def whole(self, place: Place, value: Json) -> Json:
        return strip_owned(place, value, self.scope)

    def built(self, place: Place, value: Json) -> Json:
        out = self.whole(place, value)
        if layers.fills(place, out, self.scope.layer):
            raise DocumentError(place.path, "not_expressible")
        return out

    def at(self, place: Place, items: list[Json], index: int) -> Place:
        return item_place(place, item_step(place, items, index, self.scope))

    def value(self, place: Place, a: Json, b: Json, *, exact: bool = False) -> Value:
        if not self.changed(place, a, b, exact=exact):
            return ABSENT
        if isinstance(place.node, Union):
            return self.union(place, a, b, exact=exact)
        return self.within(place, a, b, exact=exact)

    def union(self, place: Place, a: Json, b: Json, *, exact: bool) -> Json:
        node = cast("Union", place.node)
        was, now = place_variant(place, a), place_variant(place, b)
        if was is None or now is None:
            return self.whole(place, b)
        if not (isinstance(was.node, Object) and isinstance(now.node, Object)):
            if was.node == now.node:
                return self.within(now, a, b, exact=exact)
            return self.whole(now, b)
        if not is_dict(a) or not is_dict(b):
            return self.whole(now, b)
        if was.node != now.node:
            out = None if node.tag is None else self.rebuilt(was, now, a, b)
            picked = None if out is None else place_variant(place, {**a, **out})
            if out is None or picked is None or picked.node != now.node:
                raise DocumentError(place.path, "not_expressible")
            return out
        replaced = any(
            isinstance(e, Replace) and e.path == place.path
            for e in diff_at(place, a, b, self.scope)
        )
        return self.object(was, a, b, exact=exact or replaced)

    def rebuilt(
        self, was: Place, now: Place, a: dict[str, Json], b: dict[str, Json]
    ) -> dict[str, Json]:
        out = cast("dict[str, Json]", self.whole(now, b))
        before, after = cast("Object", was.node), cast("Object", now.node)
        stated = {f.wire for key in b if (f := after.by_key(key)) is not None}
        for key in a:
            then, new = before.by_key(key), after.by_key(key)
            if then is None or new is None or then.wire != new.wire:
                continue
            child = field_place(now, new)
            if new.wire not in stated and not is_owned(child, self.scope):
                out[new.wire] = _removal(child, self.scope)
        return out

    def within(self, place: Place, a: Json, b: Json, *, exact: bool) -> Json:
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
    ) -> dict[str, Json]:
        out: dict[str, Json] = {}
        keys: dict[str, Json] = dict.fromkeys([*b, *(k for k in a if k not in b)])
        for key, child in object_children(place, keys):
            if is_owned(child, self.scope):
                continue
            found = self.field(
                place, key, child, a.get(key, ABSENT), b.get(key, ABSENT), exact=exact
            )
            if not isinstance(found, Absent):
                out[key] = found
        return out

    def field(  # noqa: PLR0913 (the field's place, key and both values)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Value,
        *,
        exact: bool,
    ) -> Value:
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
    ) -> Value:
        if isinstance(before, Absent) or not self.changed(
            place, {key: before}, {}, exact=exact
        ):
            return ABSENT
        removal = _removal(child, self.scope)
        if is_dict(before) and is_dict(removal):
            found = self.value(child, before, removal, exact=exact)
            return removal if isinstance(found, Absent) else found
        return removal

    def inheritable(  # noqa: PLR0913 (as field)
        self,
        place: Place,
        key: str,
        child: Place,
        before: Value,
        after: Json,
        *,
        exact: bool,
    ) -> Value:
        named = cast("Field", child.field)
        was = {} if isinstance(before, Absent) else {key: before}
        if not self.changed(place, was, {key: after}, exact=exact):
            return ABSENT
        local = layers.is_local(named, before)
        if local and not layers.is_local(named, after):
            return None
        if local and not isinstance(before, Absent):
            return self.value(child, before, after, exact=exact)
        base = layers.localize_base(child, before, ABSENT, self.scope)
        if is_dict(base) and is_dict(after):
            found = self.value(child, base, after, exact=exact)
            if not isinstance(found, Absent):
                return found
        return self.whole(child, after)

    def in_list(self, place: Place, node: List, a: list[Json], b: list[Json]) -> Json:
        if isinstance(node.identity, Whole) or not node_objects(node.item):
            return copy_json(b)
        if isinstance(node.identity, Keyed):
            ops = self.items(place, a, b)
            if ops is not None:
                return ops
        return self.list_value(place, node, a, b)

    def added(self, place: Place, a: list[Json], b: list[Json], j: int) -> str | None:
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
        text = key_text(key)
        written = written_key(place, text)
        if (
            text.startswith(NEW)
            or written is None
            or key_text(written) != text
            or select(place, b, text, self.scope) != j
            or selection(place, a, text, self.scope).positions
            or holding(place, a, key, self.scope)
        ):
            return None
        return text

    def items(self, place: Place, a: list[Json], b: list[Json]) -> Json | None:
        matching = pair_items(place, a, b, self.scope)
        if matching.whole:
            return None
        paired = {j: i for i, j in matching.pairs}
        texts: dict[int, str] = {}
        for j in matching.only_b:
            text = self.added(place, a, b, j)
            if text is None or layers.holds_flags(item_place(place, AtStep(j)), b[j]):
                return None
            texts[j] = text
        for j, i in paired.items():
            texts[j] = selector_of(place, a, i, self.scope)
        ops: dict[str, Json] = {
            selector_of(place, a, i, self.scope): {OP: "delete"}
            for i in matching.only_a
        }
        ordered = own_order(place)
        staying = (
            set()
            if ordered
            else longest_run([paired[j] for j in range(len(b)) if j in paired])
        )
        for j, item in enumerate(b):
            i = paired.get(j)
            if i is None:
                body = self.built(item_place(place, AtStep(j)), item)
            else:
                inner = self.value(self.at(place, a, i), a[i], item)
                body = {} if isinstance(inner, Absent) else inner
            if not is_dict(body):
                return None
            if not ordered and (i is None or i not in staying):
                where: Json = "first" if j == 0 else {"after": texts[j - 1]}
                body = {**body, POSITION: where}
            if i is None or body:
                ops[texts[j]] = body
        return ops

    def list_value(
        self, place: Place, node: List, a: list[Json], b: list[Json]
    ) -> Json:
        bodies = [
            self.whole(item_place(place, AtStep(j)), item) for j, item in enumerate(b)
        ]
        if isinstance(node.identity, ByValue):
            return bodies
        pairs = pair_document(place, a, b, self.scope).pairs
        paired = {j for _, j in pairs}
        for j in range(len(b)):
            if j not in paired:
                self.built(item_place(place, AtStep(j)), b[j])
        for _, j in pair_document(place, a, bodies, self.scope).pairs:
            if j not in paired:
                raise DocumentError(self.at(place, b, j).path, "not_expressible")
        for i, j in pairs:
            inner = self.value(self.at(place, a, i), a[i], b[j])
            if isinstance(inner, Absent):
                inner = {}
            if not is_dict(inner):
                continue
            item_at = item_place(place, AtStep(j))
            identity: dict[str, Json] = {}
            for attr in _identity_attrs(place, item_at, b[j]):
                _put_attr(item_at, b[j], attr, identity)
            bodies[j] = _merged(identity, inner)
        return bodies

    def in_map(
        self,
        place: Place,
        node: Map,
        a: dict[str, Json],
        b: dict[str, Json],
        *,
        exact: bool,
    ) -> Json:
        if not node_objects(node.value):
            return copy_json(b)
        out: dict[str, Json] = {}
        for key in [*b, *(k for k in a if k not in b)]:
            child = entry_place(place, key)
            if key not in b:
                out[key] = {OP: "delete"}
            elif b[key] is None:
                raise DocumentError(child.path, "not_expressible")
            elif key not in a:
                out[key] = self.built(child, b[key])
            else:
                found = self.value(child, a[key], b[key], exact=exact)
                if not isinstance(found, Absent):
                    out[key] = found
        return out


def document(root: Object, edits: Sequence[Edit], stored: Json, scope: Scope) -> Json:
    after = apply(root, edits, stored, scope)
    written = _Writer(scope).value(root_place(root), stored, after)
    return {} if isinstance(written, Absent) else written
