import functools
from collections.abc import Callable, Container
from typing import Final, cast

from pyvelo.engine.json import ABSENT, Absent, Json, Value, copy_json, is_dict
from pyvelo.engine.normalize import is_owned
from pyvelo.engine.owned import OwnedPattern, matches, parse_owned
from pyvelo.engine.parsed import Null
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Place, Scope, field_place
from pyvelo.engine.records import (
    INSTEAD_OTHER_FAMILY,
    INSTEAD_OWN_FAMILY_KEY,
    OTHER_FAMILY,
    OWN_FAMILY_KEY,
    DocumentError,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    List,
    Node,
    Object,
    node_objects,
    schema_of,
)
from pyvelo.engine.template_files import (
    TABLE,
    Declared,
    FamilyChange,
    Fixed,
    Steps,
    Template,
    family_keyed_rule,
    family_rule,
    loaded,
    written,
)

NONE_STATED: Final[frozenset[Path]] = frozenset()


@functools.cache
def pattern(module: str, text: str) -> OwnedPattern:
    return parse_owned(text, schema_of(MODULE_ROOTS[module]))


def declaration(
    table: tuple[Declared, ...], place: Place, scope: Scope | None
) -> Declared | None:
    steps = place.path.steps
    if scope is None or scope.module is None or not steps:
        return None
    where = Path(steps[:-1])
    return next(
        (
            row
            for row in table
            if row.module == scope.module
            and row.layer in {"both", scope.layer}
            and matches(pattern(row.module, row.place), where)
        ),
        None,
    )


def _declared(place: Place, scope: Scope) -> Declared | None:
    return declaration(TABLE, place, scope)


def template_for(place: Place, scope: Scope) -> Json | Absent:
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return ABSENT
    return copy_json(loaded(row.file).rule)


def held_at(obj: Object, body: Value, steps: tuple[str, ...]) -> Value:
    value: Value = body
    node = obj
    for step in steps:
        if not is_dict(value):
            return ABSENT
        found = node.by_key(step)
        if found is None:
            return value.get(step, ABSENT)
        value = found.held_value(value)
        objects = node_objects(found.node)
        if len(objects) == 1:
            node = objects[0]
    return value


def _pruned(rule: dict[str, Json], steps: tuple[str, ...]) -> None:
    held = rule
    for step in steps[:-1]:
        below = held.get(step)
        if not is_dict(below):
            return
        held = below
    _ = held.pop(steps[-1], None)


def _merged(
    place: Place,
    scope: Scope,
    rule: dict[str, Json],
    body: dict[str, Json],
    stated: Container[Path],
) -> dict[str, Json]:
    obj = cast("Object", place.node)
    result = dict(body)
    for key, value in rule.items():
        found = obj.by_key(key)
        if found is None:
            _ = result.setdefault(key, copy_json(value))
            continue
        there = field_place(place, found)
        if is_owned(there, scope):
            continue
        held = found.held_key(body)
        if held is None:
            if there.path not in stated:
                result[found.wire] = copy_json(value)
            continue
        objects = node_objects(found.node)
        below = body[held]
        if is_dict(value) and is_dict(below) and len(objects) == 1:
            result[held] = _merged(
                Place(there.path, objects[0], found), scope, value, below, stated
            )
    return result


def templated(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    stated: Container[Path] = NONE_STATED,
) -> dict[str, Json]:
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return value
    template = loaded(row.file)
    rule = copy_json(template.rule)
    switched = held_at(place.node, value, template.switch)
    if isinstance(switched, Absent):
        switched = held_at(place.node, rule, template.switch)
    if isinstance(switched, str):
        for steps in template.drops.get(switched, ()):
            _pruned(rule, steps)
        for steps, put in template.sets.get(switched, ()):
            rule = _changed(rule, steps, put)
    return _merged(place, scope, rule, value, stated)


def put_at(held: Value, steps: Steps, value: Value) -> Value:
    """*held* with *value* at the wire *steps*, made where absent; ABSENT removes it."""
    if not steps:
        return value if isinstance(value, Absent) else copy_json(value)
    body = dict(held) if is_dict(held) else {}
    below = put_at(body.get(steps[0], ABSENT), steps[1:], value)
    if isinstance(below, Absent):
        _ = body.pop(steps[0], None)
    else:
        body[steps[0]] = below
    return body


def _changed(
    body: dict[str, Json], steps: Steps, value: Json | Absent
) -> dict[str, Json]:
    parent: Json = body
    for step in steps[:-1]:
        parent = parent.get(step) if is_dict(parent) else None
    return (
        cast("dict[str, Json]", put_at(body, steps, value)) if is_dict(parent) else body
    )


def _rule_value(rule: Value, steps: Steps) -> Value:
    for step in steps:
        if not is_dict(rule) or step not in rule:
            return ABSENT
        rule = rule[step]
    return copy_json(rule)


def _variant_values(
    template: Template, was: str | None, family: str
) -> tuple[tuple[Steps, Value], ...]:
    own = dict(template.sets.get(family, ()))
    governed = dict.fromkeys(
        s for f in (was, family) if f is not None for s, _ in template.sets.get(f, ())
    )
    return tuple(
        (steps, own[steps] if steps in own else _rule_value(template.rule, steps))
        for steps in governed
    )


@functools.cache
def declared_item(row: Declared) -> Object:
    """The schema object of the items a declaration's place names."""
    obj = schema_of(MODULE_ROOTS[row.module])
    for name in row.place.split("."):
        found: Node = obj.field(name.removesuffix("[*]")).node
        obj = cast("Object", found.item if isinstance(found, List) else found)
    return obj


def _family_of(template: Template, obj: Object, value: Value) -> str | None:
    found = held_at(obj, value, template.switch)
    if isinstance(found, Absent):
        found = held_at(obj, template.rule, template.switch)
    return found if isinstance(found, str) else None


def held_family(place: Place, scope: Scope, stored: Value) -> str | None:
    """The stored item's family, the template's where it states none."""
    row = _declared(place, scope)
    if row is None or not isinstance(place.node, Object):
        return None
    return _family_of(loaded(row.file), place.node, stored)


def own_family(change: FamilyChange, family: str | None) -> frozenset[Steps]:
    """The written keys *family* holds: all of them where the family is unknown."""
    other = change.drop.get(family or "", ())
    return frozenset(steps for steps in written(change) if steps not in other)


def family_change_of(place: Place, scope: Scope) -> Steps | None:
    """Where a family change is declared for the item, the steps its family is at."""
    row = _declared(place, scope)
    if row is None or loaded(row.file).family_change is None:
        return None
    return loaded(row.file).switch


def _family_keys(change: FamilyChange, family: str | None) -> dict[Steps, None]:
    return {} if family is None else dict.fromkeys(change.drop.get(family, ()))


def family_changed(
    place: Place,
    scope: Scope,
    value: dict[str, Json],
    moved: tuple[str | None, str],
    stated: Callable[[Steps], bool],
) -> tuple[dict[str, Json], tuple[Steps, ...]]:
    """The item with the keys another family holds dropped or reset, unless stated."""
    row = _declared(place, scope)
    template = None if row is None else loaded(row.file)
    change = None if template is None else template.family_change
    if template is None or change is None:
        return value, ()
    was, family = moved
    dropped = _family_keys(change, family)
    gained = (s for s in _family_keys(change, was) if s not in dropped)
    puts = [
        *_variant_values(template, *moved),
        *((steps, ABSENT) for steps in dropped),
        *((steps, _rule_value(template.rule, steps)) for steps in gained),
        *change.reset.get(family, ()),
    ]
    result, reached = value, list[Steps]()
    for steps, put in puts:
        if stated(steps):
            continue
        result = _changed(result, steps, put)
        reached.append(steps)
    return result, tuple(reached)


def as_moved(
    place: Place, scope: Scope, before: dict[str, Json], after: dict[str, Json]
) -> dict[str, Json]:
    """The stored item as a family change to *after*'s family alone leaves it."""
    switch = family_change_of(place, scope)
    if not switch or not isinstance(place.node, Object):
        return before
    return moved_to(place, scope, before, held_at(place.node, after, switch))


def moved_to(
    place: Place, scope: Scope, before: dict[str, Json], family: Value
) -> dict[str, Json]:
    """The stored item as a change to *family* alone leaves it."""
    was = held_family(place, scope, before)
    if not isinstance(family, str) or family == was:
        return before
    return family_changed(place, scope, before, (was, family), lambda _: False)[0]


def missing_family_keys(
    place: Place, scope: Scope, stored: Value
) -> tuple[str, dict[Steps, Json]] | None:
    """The stored item's family and the keys of it with a reset form it lacks."""
    row = _declared(place, scope)
    change = None if row is None else loaded(row.file).family_change
    family = held_family(place, scope, stored)
    if change is None or family is None or not isinstance(place.node, Object):
        return None
    own = own_family(change, family)
    resets = {steps: put for puts in change.reset.values() for steps, put in puts}
    missing = {
        steps: copy_json(put)
        for steps, put in resets.items()
        if steps in own and isinstance(held_at(place.node, stored, steps), Absent)
    }
    return (family, missing) if missing else None


def _fixed_at(
    template: Template, family: str | None
) -> dict[Steps, tuple[Json, Fixed]]:
    change = template.family_change
    reset = {} if change is None else dict(change.reset.get(family or "", ()))
    return {
        steps: (reset[steps], fixed)
        for fixed in template.fixed
        for steps in fixed.at.get(family or "", ())
    }


def _unfixed(held: Value, put: Json) -> dict[Steps, Json]:
    """The leaves of *held* that differ from the fixed value *put*, with *put*'s."""
    if isinstance(held, Absent):
        return {}
    if is_dict(put) and is_dict(held):
        return {
            (key,): copy_json(value)
            for key, value in put.items()
            if key in held and held[key] != value
        }
    return {} if held == put else {(): copy_json(put)}


def unapplied_family_keys(
    place: Place, scope: Scope, stored: Value
) -> tuple[str, tuple[tuple[Fixed, Steps, dict[Steps, Json]], ...]] | None:
    """The stored item's family and each fixed key it holds other than its value."""
    row = _declared(place, scope)
    template = None if row is None else loaded(row.file)
    family = held_family(place, scope, stored)
    if template is None or family is None or not isinstance(place.node, Object):
        return None
    found = tuple(
        (entry, steps, unfixed)
        for steps, (put, entry) in _fixed_at(template, family).items()
        if (
            unfixed := {
                (*steps, *leaf): value
                for leaf, value in _unfixed(
                    held_at(place.node, stored, steps), put
                ).items()
            }
        )
    )
    return (family, found) if found else None


def own_family_key_removed(path: Path, family: str | None) -> DocumentError:
    return DocumentError(
        path,
        "not_expressible",
        {
            "kind": "a_removed_key_the_rule_family_holds",
            "family": family,
            "why": OWN_FAMILY_KEY,
            "instead": INSTEAD_OWN_FAMILY_KEY,
        },
    )


def _key_family(
    path: Path, scope: Scope, value_at: Callable[[Path], Value]
) -> tuple[str | None, bool] | None:
    """The family of the rule the key at *path* is in, and whether it holds the key."""
    found = family_keyed_rule(path, scope)
    if found is None:
        return None
    at, steps, row = found
    template = loaded(row.file)
    change = template.family_change
    if change is None:
        return None
    family = _family_of(template, declared_item(row), value_at(at))
    return family, steps in own_family(change, family)


def is_other_family_key(
    path: Path, scope: Scope, value_at: Callable[[Path], Value]
) -> bool:
    """Whether the key at *path* is of another IP family than its rule's."""
    found = _key_family(path, scope, value_at)
    return found is not None and not found[1]


def family_field_of(path: Path, scope: Scope) -> Path | None:
    """Where the rule a family-keyed key at *path* is in states its family."""
    found = family_keyed_rule(path, scope)
    if found is None:
        return None
    at, _, row = found
    return Path((*at.steps, *map(FieldStep, loaded(row.file).switch)))


def refuse_own_family_removal(
    path: Path, scope: Scope, value_at: Callable[[Path], Value]
) -> None:
    """Refuse removing the key at *path* where its rule's family holds it."""
    if isinstance(value_at(path), Absent):
        return
    found = _key_family(path, scope, value_at)
    if found is not None and found[1]:
        raise own_family_key_removed(path, found[0])


def dropped_family_key(
    place: Place, scope: Scope, before: Value, after: Value
) -> DocumentError | None:
    """Refuse a key of *after*'s family that *before* holds and *after* drops."""
    row = _declared(place, scope)
    template = None if row is None else loaded(row.file)
    change = None if template is None else template.family_change
    if change is None or not is_dict(before) or not is_dict(after):
        return None
    family = held_family(place, scope, after)
    own = own_family(change, family)
    return next(
        (
            own_family_key_removed(
                Path((*place.path.steps, *map(FieldStep, steps))), family
            )
            for steps in written(change)
            if steps in own
            and isinstance(_rule_value(after, steps), Absent)
            and not isinstance(_rule_value(before, steps), Absent)
        ),
        None,
    )


def refuse_family_keys(
    place: Place,
    scope: Scope,
    value: Value,
    stored: Value,
    at: Callable[[Steps], object],
) -> None:
    """Refuse a stated key the item's family does not hold or holds at one value."""
    row = _declared(place, scope)
    template = None if row is None else loaded(row.file)
    change = None if template is None else template.family_change
    if template is None or change is None or not is_dict(value):
        return
    family = held_family(place, scope, value)
    own = own_family(change, family)
    fixed = _fixed_at(template, family)
    kept = held_family(place, scope, stored) == family
    for steps in written(change):
        found = at(steps)
        path = Path((*place.path.steps, *map(FieldStep, steps)))
        if found is None:
            continue
        if isinstance(found, Null):
            if steps in own:
                raise DocumentError(path, "null_refused")
            continue
        held = _rule_value(value, steps)
        if steps not in own and not (kept and held == _rule_value(stored, steps)):
            data: dict[str, Json] = {"family": family, "why": OTHER_FAMILY}
            raise DocumentError(
                path, "other_family", {**data, "instead": INSTEAD_OTHER_FAMILY}
            )
        if steps in fixed and _stated_unfixed(
            steps, fixed[steps][0], (value, stored if kept else None), at
        ):
            raise _not_applied(path, family, fixed[steps][1])


def _stated_unfixed(
    steps: Steps,
    put: Json,
    held: tuple[Value, Value | None],
    at: Callable[[Steps], object],
) -> bool:
    """Whether a leaf differs from the fixed *put*: stated ones only, unless moved."""
    value, stored = held
    leaves = [(key,) for key in put] if is_dict(put) else [()]
    for leaf in leaves:
        whole = (*steps, *leaf)
        now = _rule_value(value, whole)
        if isinstance(now, Absent) or now == _rule_value(put, leaf):
            continue
        if stored is None or (
            at(whole) is not None and now != _rule_value(stored, whole)
        ):
            return True
    return False


def _not_applied(path: Path, family: str | None, fixed: Fixed) -> DocumentError:
    data: dict[str, Json] = {"family": family, "why": fixed.why}
    return DocumentError(path, "not_applied", {**data, "instead": fixed.instead})


def refuse_family_line(
    path: Path, scope: Scope, value_at: Callable[[Path], Value], value: Value
) -> None:
    """Refuse *value* at *path* where it leaves its rule as no document states it."""
    found = family_rule(path, scope)
    if found is None:
        return
    at, row = found
    rest = path.steps[len(at.steps) :]
    if not all(isinstance(step, FieldStep) for step in rest):
        return
    before = value_at(at)
    after = put_at(before, tuple(cast("FieldStep", step).wire for step in rest), value)
    place = Place(at, declared_item(row), None)
    dropped = dropped_family_key(place, scope, before, after)
    if dropped is not None:
        raise dropped
    refuse_family_keys(place, scope, after, before, changes(before, after))


def changes(before: Value, after: Value) -> Callable[[Steps], object]:
    """*after*'s value at the steps where it differs from *before*, else None."""

    def changed(steps: Steps) -> object:
        now = _rule_value(after, steps)
        unchanged = isinstance(now, Absent) or now == _rule_value(before, steps)
        return None if unchanged else now

    return changed
