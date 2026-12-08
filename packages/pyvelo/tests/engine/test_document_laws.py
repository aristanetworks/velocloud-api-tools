import copy
import random
from collections.abc import Iterator
from uuid import UUID

import pytest
from document_selectors import document_path
from hypothesis import assume, event, example, given, reject
from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.segment import (
    BgpNeighbor,
    SegmentBgp,
)
from pyvelo.client.models.configuration.profile_segments import segment_template
from pyvelo.engine import choices, export, layers
from pyvelo.engine.diff import Add, Edit, Locator, Remove, Set, apply, place_at
from pyvelo.engine.document import (
    Context,
    DocumentError,
    named,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.fallbacks import fallback
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    is_dict,
    is_list,
    same_json,
)
from pyvelo.engine.normalize import (
    default_of,
    holds_default,
    is_dead,
    is_owned,
    new_item_id_field,
)
from pyvelo.engine.pairing import index_of, item_step, key_fields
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
    variant,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    WRITTEN_ROOTS,
    Field,
    List,
    Map,
    Object,
    Scalar,
    Tuple,
    Whole,
    node_objects,
    schema_of,
)
from pyvelo.engine.secrets import MASK, is_secret
from pyvelo.engine.stated import stated
from pyvelo.engine.text import key_text

from .document_support import PROFILE_QOS, QOS, RULES, qos
from .generate import Gen
from .laws import judged
from .strategies import (
    LAW_MODULES,
    PROPERTY_SETTINGS,
    documents,
    fields_at,
    fills_its_layer_defaults,
    follows_section_transition,
    patches,
    strip_secrets,
)
from .test_names import LOOKUP
from .test_target_lists import rule

_ATTEMPTS = 6

type Case = tuple[Object, Context, Json, Json]
type OneCase = tuple[Object, Context, Json]
type PlaceCase = tuple[Object, Context, Json, Path, Json]

_LAYERS: tuple[Layer, ...] = ("edge", "profile")


@st.composite
def _root_and_scope(draw: st.DrawFn) -> tuple[Object, Scope]:
    module = draw(st.sampled_from(LAW_MODULES))
    layer = draw(st.sampled_from(_LAYERS))
    return schema_of(MODULE_ROOTS[module]), Scope(layer, module)


@st.composite
def _context(draw: st.DrawFn, root: Object, scope: Scope) -> Context:
    profile: Value = ABSENT
    if scope.layer == "edge" and draw(st.booleans()):
        profile = strip_secrets(root, draw(documents(root, "profile")))
        event("edge with a profile")
    return Context(scope, profile=profile, names=LOOKUP)


@st.composite
def cases_of_one(draw: st.DrawFn) -> OneCase:
    root, scope = draw(_root_and_scope())
    ctx = draw(_context(root, scope))
    s = strip_secrets(root, draw(documents(root, scope.layer, profile=ctx.profile)))
    return root, ctx, s


@st.composite
def cases_with_patch(draw: st.DrawFn) -> Case:
    root, ctx, s = draw(cases_of_one())
    for _ in range(_ATTEMPTS):
        d = draw(patches(root, s, ctx.scope))
        try:
            _ = target(root, d, s, ctx=ctx)
        except DocumentError as error:
            event(f"document refused: {error.rule}")
            continue
        event("document read")
        return root, ctx, s, d
    return reject()


def is_prefix(a: Path, b: Path) -> bool:
    return b.steps[: len(a.steps)] == a.steps


def _entry_key(place: Place, key: str) -> str | int:
    node = place.node
    assert isinstance(node, Map)
    if node.key.types and all(t is int for t in node.key.types):
        try:
            number = int(key)
        except ValueError:
            return key
        return number if str(number) == key else key
    return key


def _list_items(
    chosen: Place, node: List, value: list[Json], scope: Scope
) -> Iterator[tuple[Place, Json]]:
    if isinstance(node.identity, Whole):
        return
    for index, item in enumerate(value):
        yield item_place(chosen, item_step(chosen, value, index, scope)), item


def _below(place: Place, value: Json, scope: Scope) -> Iterator[tuple[Place, Json]]:
    chosen = variant(place, value)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        for key, child in object_children(chosen, value):
            if child.field is not None:
                yield child, value[key]
    elif isinstance(node, List) and is_list(value):
        yield from _list_items(chosen, node, value, scope)
    elif isinstance(node, Map) and is_dict(value):
        for key, item in value.items():
            yield entry_place(chosen, _entry_key(chosen, key)), item
    elif isinstance(node, Tuple) and is_list(value):
        for index, item in enumerate(value[: len(node.items)]):
            yield tuple_place(chosen, index), item


def _walk(place: Place, value: Json, scope: Scope) -> Iterator[tuple[Place, Json]]:
    for child, item in _below(place, value, scope):
        if is_secret(child.field) or is_dead(child):
            continue
        yield child, item
        yield from _walk(child, item, scope)


def _scalar_places(root: Object, s: Json, scope: Scope) -> list[tuple[Path, Json]]:
    found: list[tuple[Path, Json]] = []
    for place, value in _walk(root_place(root), s, scope):
        chosen = variant(place, value)
        if (
            place.field is not None
            and not layers.is_marker(place.field)
            and chosen is not None
            and isinstance(chosen.node, Scalar)
            and value is not None
        ):
            found.append((place.path, value))
    return found


def _inheriting_selectors(root: Object, s: Json, scope: Scope) -> list[Path]:
    if scope.layer != "edge":
        return []
    found: list[Path] = []
    for place, value in _walk(root_place(root), s, scope):
        chosen = variant(place, value)
        node = None if chosen is None else chosen.node
        if (
            place.field is not None
            and layers.flag_key(place.field) is not None
            and layers.inherits_here(place.field, scope)
            and not layers.runs_local(place.field, value)
        ):
            found.append(place.path)
        elif isinstance(node, Object) and layers.inherits_item(node, value):
            assert chosen is not None
            assert is_dict(value)
            found.extend(layers.taken_from_profile(chosen, value, scope))
    return found


@st.composite
def cases_with_place(draw: st.DrawFn) -> PlaceCase:
    root, ctx, s = draw(cases_of_one())
    inheriting = _inheriting_selectors(root, s, ctx.scope)
    found = [
        (path, value)
        for path, value in _scalar_places(root, s, ctx.scope)
        if not any(is_prefix(at, path) for at in inheriting)
    ]
    if not found:
        event("no scalar place")
        reject()
    path, held = draw(st.sampled_from(found))
    return root, ctx, s, path, held


def _without_dead(place: Place, value: Json) -> Json:
    chosen = variant(place, value)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
        return value
    return {
        key: _without_dead(child, value[key])
        for key, child in object_children(chosen, value)
        if not is_dead(child)
    }


def _absent_defaults(root: Object, s: Json, scope: Scope) -> list[tuple[Path, Json]]:
    found: list[tuple[Path, Json]] = []
    places = [(root_place(root), s), *_walk(root_place(root), s, scope)]
    for place, value in places:
        chosen = variant(place, value)
        if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
            continue
        for child in chosen.node.fields:
            here = field_place(chosen, child)
            fallback = default_of(child, scope)
            if isinstance(fallback, Absent) or fallback is None:
                continue
            fallback = _without_dead(here, layers.without_markers(here, fallback))
            if (
                not any(k in value for k in (child.wire, *child.keys))
                and layers.writable(child, scope.layer)
                and not is_owned(here, scope)
                and not is_secret(child)
                and not is_dead(here)
            ):
                found.append((here.path, fallback))
    return found


@st.composite
def cases_with_absent_default(draw: st.DrawFn) -> PlaceCase:
    module = draw(st.sampled_from(LAW_MODULES))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope("profile", module)
    s = strip_secrets(root, draw(documents(root, "profile")))
    found = _absent_defaults(root, s, scope)
    if not found:
        event("no absent default")
        reject()
    path, held = draw(st.sampled_from(found))
    return root, Context(scope, names=LOOKUP), s, path, held


def _first_secret_value() -> tuple[Object, Scope, Json, Path]:
    for module in sorted(WRITTEN_ROOTS):
        root, scope = schema_of(WRITTEN_ROOTS[module]), Scope("profile", module)
        for seed in range(200):
            rng = random.Random(seed)
            value = Gen(rng, 6, extras=False).value(root, 0)
            for place, held in _secret_places(root_place(root), value, scope):
                if held is not None:
                    return root, scope, value, place.path
    raise AssertionError("no root holds a stored secret")


def _secret_places(
    place: Place, value: Json, scope: Scope
) -> Iterator[tuple[Place, Json]]:
    for child, item in _below(place, value, scope):
        if is_secret(child.field):
            yield child, item
        else:
            yield from _secret_places(child, item, scope)


def stored_secret_case() -> tuple[Object, Scope, Json, Path]:
    return _first_secret_value()


def remove_at(root: Object, value: Json, path: Path, scope: Scope) -> Json:
    def go(place: Place, here: Json, steps: tuple[object, ...]) -> Json:
        chosen = variant(place, here)
        assert chosen is not None
        step, rest = steps[0], steps[1:]
        if isinstance(step, FieldStep):
            assert is_dict(here)
            assert isinstance(chosen.node, Object)
            key = next(
                k for k, c in object_children(chosen, here) if c.path.steps[-1] == step
            )
            if not rest:
                return {k: v for k, v in here.items() if k != key}
            found = chosen.node.by_key(step.wire)
            assert found is not None
            return {**here, key: go(field_place(chosen, found), here[key], rest)}
        if isinstance(step, EntryStep):
            assert is_dict(here)
            key = str(step.key)
            if not rest:
                return {k: v for k, v in here.items() if k != key}
            return {**here, key: go(entry_place(chosen, step.key), here[key], rest)}
        assert is_list(here)
        if isinstance(step, ItemStep):
            index = index_of(chosen, here, step.key, scope)
            assert index is not None
        else:
            assert isinstance(step, AtStep)
            index = step.index
        below = (
            item_place(chosen, step)
            if isinstance(chosen.node, List)
            else tuple_place(chosen, index)
        )
        return [*here[:index], go(below, here[index], rest), *here[index + 1 :]]

    return go(root_place(root), value, path.steps)


@PROPERTY_SETTINGS
@given(cases_with_patch())
def test_c1_a_document_read_twice_plans_nothing(case: Case) -> None:
    root, ctx, s, d = case
    scope = ctx.scope
    first = read_document(root, d, s, ctx=ctx)
    assume(not any(n.rule == "not_idempotent" for n in first.notes))
    judged()
    t = apply(root, plan_edits(root, s, first, scope), s, scope)
    again = read_document(root, d, t, ctx=ctx)
    plan = plan_edits(root, t, again, scope)
    assert [
        e
        for e in plan
        if not _regenerates_a_replaced_neighbour_id(root, d, t, e, scope)
    ] == []


def _inheriting_without_a_profile() -> Case:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    stored: Json = {
        "segments": [
            {
                "segment": {"name": "S0"},
                "edgeDirect": {
                    "override": False,
                    "providers": [
                        {
                            "logicalId": "00000000-0000-0000-0000-000000000001",
                            "config": {},
                        }
                    ],
                },
            }
        ]
    }
    return (
        root,
        Context(scope),
        stored,
        {"segments": {"S0": {"edgeDirect": {"override": True}}}},
    )


def _new_zscaler_config() -> Case:
    return (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Context(Scope("edge", "deviceSettings")),
        {"lan": {}, "segments": []},
        {"lan": {}, "segments": [], "zscaler": {"config_": {"cloud": "1"}}},
    )


def _new_snmp_config() -> Case:
    return (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Context(Scope("edge", "deviceSettings")),
        {"lan": {}, "segments": []},
        {"snmp": {"v2c": {"enabled": True}}},
    )


def _returns_with_a_site_edit() -> Case:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    provider, removed, profile_only, site, link = (
        str(UUID(int=i)) for i in range(1, 6)
    )
    shared: dict[str, Json] = {"logicalId": provider, "config": {"enabled": True}}
    profile: Json = {
        "segments": [
            {
                "segment": {"name": "S0"},
                "edgeDirect": {
                    "providers": [shared, {"logicalId": profile_only, "config": {}}]
                },
            }
        ]
    }
    stored: Json = {
        "segments": [
            {
                "segment": {"name": "S0"},
                "edgeDirect": {
                    "override": True,
                    "providers": [
                        {
                            **shared,
                            "sites": [
                                {
                                    "logicalId": site,
                                    "data": {
                                        "enabled": True,
                                        "linkInternalLogicalId": link,
                                    },
                                }
                            ],
                        },
                        {"logicalId": removed, "config": {}},
                    ],
                },
            }
        ]
    }
    doc: Json = {
        "segments": {
            "S0": {
                "edgeDirect": {
                    "override": False,
                    "providers": {
                        provider: {"sites": {site: {"data": {"enabled": False}}}}
                    },
                }
            }
        }
    }
    return root, Context(scope, profile=profile), stored, doc


@PROPERTY_SETTINGS
@example(_inheriting_without_a_profile())
@example(_new_zscaler_config())
@example(_new_snmp_config())
@example(_returns_with_a_site_edit())
@given(cases_with_patch())
def test_c2_every_edit_is_held_by_what_the_document_states(case: Case) -> None:
    root, ctx, s, d = case
    reading = read_document(root, d, s, ctx=ctx)
    found = stated(root, d, s, ctx.scope)
    edits = plan_edits(root, s, reading, ctx.scope)
    if ctx.scope.layer == "profile" and any(_builds_edge_only(root, e) for e in edits):
        event("a profile object built with edge-only fields (a pinned defect)")
        return
    judged()
    unheld = found.unheld(edits)
    built = [e for e in unheld if fills_its_layer_defaults(root, found, e, ctx.scope)]
    if built:
        event("a built object given its fixed ref and the defaults its layer fills")
    left = [e for e in unheld if e not in built]
    before = Locator(root, s, ctx.scope)
    after = Locator(root, reading.value, ctx.scope)
    remaining = [
        e for e in left if not follows_section_transition(found, e, before, after, ctx)
    ]
    if len(remaining) < len(left):
        event("a declared transition between edge settings and the profile")
    left = remaining
    routes = [e for e in left if _adds_a_v6_route_with_its_netmask(e)]
    if routes:
        event("an IPv6 static route added with its netmask (a pinned defect)")
    assert [e for e in left if e not in routes] == []


def test_nested_config_fills_require_the_expected_values() -> None:
    root, ctx, stored, doc = _new_zscaler_config()
    reading = read_document(root, doc, stored, ctx=ctx)
    held = stated(root, doc, stored, ctx.scope)
    (built,) = plan_edits(root, stored, reading, ctx.scope)
    assert isinstance(built, Set)
    assert is_dict(built.after)
    config = built.after["config"]
    assert is_dict(config)
    before = Locator(root, stored, ctx.scope)
    assert follows_section_transition(
        held, built, before, Locator(root, reading.value, ctx.scope), ctx
    )

    changed: Json = {"config": {**config, "enabled": 0}}
    false_default = Set(built.path, ABSENT, changed)
    corrupted: Json = {"lan": {}, "segments": [], "zscaler": changed}
    assert not follows_section_transition(
        held, false_default, before, Locator(root, corrupted, ctx.scope), ctx
    )

    only_override: Json = {"zscaler": {"config_": {"override": True}}}
    unstated_cloud = stated(root, only_override, stored, ctx.scope)
    assert not follows_section_transition(
        unstated_cloud, built, before, Locator(root, reading.value, ctx.scope), ctx
    )


def test_a_whole_localized_section_matches_default_values_exactly() -> None:
    root, context, _, _ = _new_zscaler_config()
    stored: Json = {"lan": {}, "segments": [], "zscaler": {}}
    profile: Json = {"zscaler": {"config": {"cloud": "example", "enabled": False}}}
    ctx = Context(context.scope, profile=profile)
    doc: Json = {"zscaler": {"config_": {"override": True}}}
    reading = read_document(root, doc, stored, ctx=ctx)
    held = stated(root, doc, stored, ctx.scope)
    (built,) = plan_edits(root, stored, reading, ctx.scope)
    assert isinstance(built, Set)
    assert built.path == Path((FieldStep("zscaler"), FieldStep("config")))
    assert is_dict(built.after)
    before = Locator(root, stored, ctx.scope)
    assert follows_section_transition(
        held, built, before, Locator(root, reading.value, ctx.scope), ctx
    )

    changed = Set(built.path, ABSENT, {**built.after, "enabled": 0})
    after = Locator(root, apply(root, [changed], stored, ctx.scope), ctx.scope)
    assert not follows_section_transition(held, changed, before, after, ctx)


def test_explicit_takeover_cannot_account_for_a_return_to_profile() -> None:
    root, ctx, stored, doc = _returns_with_a_site_edit()
    reading = read_document(root, doc, stored, ctx=ctx)
    (removed,) = (
        edit
        for edit in plan_edits(root, stored, reading, ctx.scope)
        if isinstance(edit, Remove)
    )
    returning = stated(root, doc, stored, ctx.scope)
    takeover: Json = {"segments": {"S0": {"edgeDirect": {"override": True}}}}
    staying_local = stated(root, takeover, stored, ctx.scope)
    before = Locator(root, stored, ctx.scope)
    after = Locator(root, reading.value, ctx.scope)

    assert not follows_section_transition(staying_local, removed, before, after, ctx)
    assert not follows_section_transition(
        returning | staying_local, removed, before, after, ctx
    )
    assert follows_section_transition(
        staying_local | returning, removed, before, after, ctx
    )


def test_return_to_profile_holds_only_the_profile_membership_removal() -> None:
    root, ctx, stored, doc = _returns_with_a_site_edit()
    reading = read_document(root, doc, stored, ctx=ctx)
    held = stated(root, doc, stored, ctx.scope)
    edits = plan_edits(root, stored, reading, ctx.scope)
    (removed,) = (edit for edit in edits if isinstance(edit, Remove))
    (site,) = (edit for edit in edits if edit.path.steps[-1] == FieldStep("enabled"))
    assert held.unheld(edits) == [removed]
    before = Locator(root, stored, ctx.scope)
    after = Locator(root, reading.value, ctx.scope)
    assert follows_section_transition(held, removed, before, after, ctx)
    assert not follows_section_transition(held, site, before, after, ctx)

    shared = Path((*removed.path.steps[:-1], ItemStep(str(UUID(int=1)))))
    shared_data = before.value_at(shared)
    assert not isinstance(shared_data, Absent)
    extra = Remove(shared, shared_data)
    bad = apply(root, [extra], reading.value, ctx.scope)
    assert not follows_section_transition(
        held, extra, before, Locator(root, bad, ctx.scope), ctx
    )


def _replaced_in(d: Json, path: Path) -> bool:
    here = d
    for step in path.steps:
        if is_dict(here):
            if here.get("_op") == "replace":
                return True
            keys = (
                [step.wire]
                if isinstance(step, FieldStep)
                else [str(step.key), key_text(step.key)]
                if isinstance(step, ItemStep)
                else []
            )
            found = next((k for k in keys if k in here), None)
            if found is None:
                return False
            here = here[found]
        elif is_list(here) and isinstance(step, AtStep) and step.index < len(here):
            here = here[step.index]
        else:
            return False
    return False


def _regenerates_a_replaced_neighbour_id(
    root: Object, d: Json, t: Json, edit: Edit, scope: Scope
) -> bool:
    if not isinstance(edit, Set) or not edit.path.steps:
        return False
    owner = place_at(root, t, Path(edit.path.steps[:-1]), scope)
    if owner is None or not isinstance(owner.node, Object):
        return False
    id_field = new_item_id_field(owner.node)
    last = edit.path.steps[-1]
    return (
        owner.node.cls is BgpNeighbor
        and id_field is not None
        and isinstance(last, FieldStep)
        and last.wire == id_field.wire
        and _replaced_in(d, document_path(root, t, Path(edit.path.steps[:-1]), scope))
    )


def _adds_a_v6_route_with_its_netmask(edit: Edit) -> bool:
    last = edit.path.steps[-1] if edit.path.steps else None
    return (
        isinstance(edit, Add)
        and last == FieldStep("staticV6")
        and is_dict(edit.item)
        and "netmask" in edit.item
    )


def _builds_edge_only(root: Object, edit: Edit) -> bool:
    if not isinstance(edit, Set) or not isinstance(edit.before, Absent):
        return False
    if not is_dict(edit.after):
        return False
    return any(
        (inner := obj.by_key(key)) is not None and not layers.writable(inner, "profile")
        for found in fields_at(root, edit.path)
        for obj in node_objects(found.node)
        for key in edit.after
    )


@PROPERTY_SETTINGS
@given(cases_of_one())
def test_c3_the_export_plans_nothing(case: OneCase) -> None:
    root, ctx, s = case
    scope = ctx.scope
    reading = read_document(root, named(root, s, scope), s, ctx=ctx)
    judged()
    assert plan_edits(root, s, reading, scope) == ()


def _derived_flags(place: Place, value: Json, scope: Scope) -> frozenset[str]:
    chosen = variant(place, value)
    if chosen is None or not isinstance(chosen.node, Object):
        return frozenset()
    return export.derived_flags(chosen, chosen.node, scope)


def _taken(place: Place, value: Json, scope: Scope) -> frozenset[Path]:
    chosen = variant(place, value)
    if (
        scope.layer != "edge"
        or chosen is None
        or not isinstance(chosen.node, Object)
        or not is_dict(value)
    ):
        return frozenset()
    if chosen.field is not None:
        return export.taken_section_paths(chosen, value, scope)
    if not layers.inherits_item(chosen.node, value):
        return frozenset()
    return frozenset(layers.taken_from_profile(chosen, value, scope))


_NONE_TAKEN: frozenset[Path] = frozenset()


def _given(place: Place, value: Json, scope: Scope) -> frozenset[Path]:
    chosen = variant(place, value)
    if chosen is None or not isinstance(chosen.node, Object) or not is_dict(value):
        return frozenset()
    return export.left_out(chosen, choices.exported(chosen, scope, value))


def _under_any(path: Path, above: frozenset[Path]) -> bool:
    return any(Path(path.steps[:end]) in above for end in range(len(path.steps) + 1))


def _stateable(
    place: Place,
    value: Json,
    scope: Scope,
    taken: frozenset[Path] = _NONE_TAKEN,
    given: frozenset[Path] = _NONE_TAKEN,
) -> Iterator[tuple[Place, Json]]:
    flags = _derived_flags(place, value, scope)
    taken = taken | _taken(place, value, scope)
    given = given | _given(place, value, scope)
    for child, item in _below(place, value, scope):
        field = child.field
        if (
            is_secret(field)
            or is_owned(child, scope)
            or (field is not None and not layers.writable(field, scope.layer))
            or (field is not None and field.wire in flags)
            or child.path in taken
            or (_under_any(child.path, given) and holds_default(child, item, scope))
        ):
            continue
        yield child, item
        yield from _stateable(child, item, scope, taken, given)


def _stateable_leaves(root: Object, s: Json, scope: Scope) -> list[tuple[Path, Json]]:
    found: list[tuple[Path, Json]] = []
    for place, value in _stateable(root_place(root), s, scope):
        chosen = variant(place, value)
        if (
            place.field is None
            or chosen is None
            or not isinstance(chosen.node, Scalar)
            or (
                value is None
                and layers.null_reads_as(place.field, scope) not in {"inherit", "null"}
            )
        ):
            continue
        found.append((place.path, value))
    return found


def unstated_leaves(root: Object, scope: Scope, s: Json, exported: Json) -> list[Path]:
    found = stated(root, exported, s, scope)
    return [
        path
        for path, value in _stateable_leaves(root, s, scope)
        if not found.says(path)
        and not (path in found.fills and same_json(found.fills[path], value))
    ]


@PROPERTY_SETTINGS
@given(cases_with_place())
def test_c4_stating_the_held_value_is_no_edit(case: PlaceCase) -> None:
    root, ctx, s, path, held = case
    doc = nest(document_path(root, s, path, ctx.scope), held)
    reading = read_document(root, doc, s, ctx=ctx)
    judged()
    assert plan_edits(root, s, reading, ctx.scope) == ()


@PROPERTY_SETTINGS
@given(cases_with_absent_default())
def test_c4_pin_writes_the_held_value(case: PlaceCase) -> None:
    root, ctx, s, path, held = case
    doc = nest(document_path(root, s, path, ctx.scope), {"_pin": held})
    reading = read_document(root, doc, s, ctx=ctx)
    edits = plan_edits(root, s, reading, ctx.scope)
    judged()
    assert any(is_prefix(path, e.path) for e in edits)


def test_n4_a_mask_on_a_stored_secret_is_no_edit() -> None:
    root, scope, s, path = stored_secret_case()
    doc = nest(document_path(root, s, path, scope), MASK)
    reading = read_document(root, doc, s, ctx=Context(scope))
    assert plan_edits(root, s, reading, scope) == ()


def test_n4_a_mask_with_nothing_stored_is_refused() -> None:
    root, scope, s, path = stored_secret_case()
    doc = nest(document_path(root, s, path, scope), MASK)
    with pytest.raises(DocumentError) as raised:
        _ = target(root, doc, remove_at(root, s, path, scope), ctx=Context(scope))
    assert raised.value.rule == "masked_secret"


@pytest.mark.parametrize("layer", _LAYERS)
def test_c3_a_field_stored_under_two_spellings_exports_the_value_read(
    layer: Layer,
) -> None:
    root = schema_of(SegmentBgp)
    scope = Scope(layer, "deviceSettings")
    s: Json = {"ASN": "65001", "asn": None}
    exported = named(root, s, scope)
    assert is_dict(exported)
    assert exported["asn"] == "65001"
    reading = read_document(root, exported, s, ctx=Context(scope))
    assert plan_edits(root, s, reading, scope) == ()


@PROPERTY_SETTINGS
@given(st.data())
def test_c3_every_stateable_leaf_is_under_a_place_the_export_states(
    data: st.DataObject,
) -> None:
    root, ctx, s = data.draw(cases_of_one())
    exported = named(root, s, ctx.scope)
    judged()
    assert unstated_leaves(root, ctx.scope, s, exported) == []


@pytest.mark.parametrize(
    "held",
    [{"name": None}, {"logicalId": None}, {"backhaulEdgesAutoSelection": False}],
)
def test_c3_a_default_route_cfg_a_choice_gives_away_is_not_a_missing_leaf(
    held: dict[str, Json],
) -> None:
    root = schema_of(MODULE_ROOTS["QOS"])
    scope = Scope("profile", "QOS")
    rule = copy.deepcopy(segment_template("QOS")["rules"][0])
    rule["action"]["edge2EdgeRouteAction"]["routeCfg"] = held
    s: Json = {
        "segments": [
            {
                "segment": {
                    "segmentId": 0,
                    "name": "Global Segment",
                    "type": "REGULAR",
                },
                "rules": [rule],
            }
        ]
    }
    exported = named(root, s, scope)
    assert unstated_leaves(root, scope, s, exported) == []
    reading = read_document(root, exported, s, ctx=Context(scope))
    assert plan_edits(root, s, reading, scope) == ()


def test_c3_completeness_finds_an_export_that_drops_a_kept_site_field() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    service = "a0000000-0000-4000-8000-00000000000a"
    site = "c0000000-0000-4000-8000-00000000000c"
    link = "d0000000-0000-4000-8000-00000000000d"
    stored: Json = {
        "segments": [
            {
                "segment": {"name": "S0"},
                "edgeDirect": {
                    "enabled": True,
                    "override": False,
                    "providers": [
                        {
                            "logicalId": service,
                            "config": {"enabled": True},
                            "sites": [
                                {
                                    "logicalId": site,
                                    "data": {
                                        "enabled": False,
                                        "linkInternalLogicalId": link,
                                    },
                                }
                            ],
                        }
                    ],
                },
            }
        ]
    }
    doc = export.named(root, stored, scope)
    assert unstated_leaves(root, scope, stored, doc) == []

    assert is_dict(doc)
    segments = doc["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert is_dict(segment)
    direct = segment["edge_direct"]
    assert is_dict(direct)
    providers = direct["providers"]
    assert isinstance(providers, list)
    provider = providers[0]
    assert is_dict(provider)
    sites = provider["sites"]
    assert isinstance(sites, list)
    row = sites[0]
    assert is_dict(row)
    data = row["data"]
    assert is_dict(data)
    del data["enabled"]

    assert unstated_leaves(root, scope, stored, doc) == [
        Path(
            (
                FieldStep("segments"),
                ItemStep("S0"),
                FieldStep("edgeDirect"),
                FieldStep("providers"),
                ItemStep(service),
                FieldStep("sites"),
                ItemStep(site),
                FieldStep("data"),
                FieldStep("enabled"),
            )
        )
    ]


def test_c3_completeness_fails_for_an_export_that_leaves_out_a_leaf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = schema_of(MODULE_ROOTS["firewall"])
    scope = Scope("profile", "firewall")
    s: Json = {"firewall_enabled": True, "syslog_forwarding": False}
    assert unstated_leaves(root, scope, s, export.named(root, s, scope)) == []
    original = export.named

    def forgetful(root: Object, value: Json, scope: Scope) -> Json:
        found = original(root, value, scope)
        assert is_dict(found)
        return {k: v for k, v in found.items() if k != "firewall_enabled"}

    monkeypatch.setattr(export, "named", forgetful)
    lacking = unstated_leaves(root, scope, s, export.named(root, s, scope))
    assert lacking == [Path((FieldStep("firewall_enabled"),))]


def test_c3_completeness_finds_an_export_that_drops_a_leaf_inside_a_rule(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    s = qos(rule("Web", match={"dport_low": 80}), rule("Mail", match={"dport_low": 25}))
    assert unstated_leaves(QOS, PROFILE_QOS, s, export.named(QOS, s, PROFILE_QOS)) == []
    original = export.named

    def forgetful(root: Object, value: Json, scope: Scope) -> Json:
        found = original(root, value, scope)
        assert is_dict(found)
        segments = found["segments"]
        assert is_list(segments)
        segment = segments[0]
        assert is_dict(segment)
        rules = segment["rules"]
        assert is_list(rules)
        match = rules[1]["match"] if is_dict(rules[1]) else None
        assert is_dict(match)
        del match["destination_port_low"]
        return found

    monkeypatch.setattr(export, "named", forgetful)
    lacking = unstated_leaves(QOS, PROFILE_QOS, s, export.named(QOS, s, PROFILE_QOS))
    mail = RULES.child(ItemStep("Mail"))
    assert lacking == [mail.child(FieldStep("match")).child(FieldStep("dport_low"))]


def test_a_rule_whose_name_is_another_rules_id_is_named_by_its_position() -> None:
    default: dict[str, Json] = {"match": {}, "action": {"QoS": {}}}
    s: Json = {
        "segments": [
            {
                "segment": {"name": "b"},
                "defaults": [
                    {"name": "1", **default, "ruleLogicalId": "a"},
                    {"name": "a", **default},
                ],
            }
        ]
    }
    rules = (FieldStep("segments"), ItemStep("b"), FieldStep("defaults"))
    name = Path((*rules, ItemStep("a"), FieldStep("name")))
    assert (name, "a") in _scalar_places(QOS, s, PROFILE_QOS)
    named = document_path(QOS, s, name, PROFILE_QOS)
    assert named == Path((*rules, AtStep(1), FieldStep("name")))
    reading = read_document(QOS, nest(named, "a"), s, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, s, reading, PROFILE_QOS) == ()


def _complete_of(root: Object, s: Json, scope: Scope) -> dict[str, Json]:
    exported = named(root, s, scope)
    assert is_dict(exported)
    return {"_form": "complete", **exported}


@PROPERTY_SETTINGS
@given(cases_of_one())
def test_c10_the_export_plans_nothing(case: OneCase) -> None:
    root, ctx, s = case
    reading = read_document(root, _complete_of(root, s, ctx.scope), s, ctx=ctx)
    judged()
    assert plan_edits(root, s, reading, ctx.scope) == ()


type _LeftOut = tuple[dict[str, Json], str, Object, Field]


def _keys_of(place: Place) -> tuple[Field, ...]:
    return tuple(named for chain in key_fields(place) or () for named in chain)


def _stated_fields(
    place: Place, document: Json, scope: Scope, keys: tuple[Field, ...] = ()
) -> Iterator[_LeftOut]:
    objects = node_objects(place.node)
    if is_dict(document) and len(objects) == 1:
        obj = objects[0]
        at = Place(place.path, obj, place.field)
        flags = layers.flag_fields(obj)
        for key, value in document.items():
            found = obj.by_key(key)
            if found is None:
                continue
            there = field_place(at, found)
            chosen = variant(there, value) if is_dict(value) else None
            if not (
                isinstance(found.node, Object)
                or (chosen is not None and isinstance(chosen.node, Object))
                or any(found is k for k in keys)
                or layers.is_marker(found)
                or found in flags
                or layers.refused_at(there, scope) is not None
            ):
                yield document, key, obj, found
            yield from _stated_fields(there, value, scope, keys)
        return
    node = place.node
    if isinstance(node, List) and is_list(document):
        for index, item in enumerate(document):
            at = item_place(place, AtStep(index))
            yield from _stated_fields(at, item, scope, _keys_of(place))
    elif isinstance(node, Map) and is_dict(document):
        for key, item in document.items():
            yield from _stated_fields(entry_place(place, key), item, scope)


@PROPERTY_SETTINGS
@given(cases_of_one(), st.randoms(use_true_random=False))
def test_c14_a_complete_document_is_refused_where_a_left_out_field_has_no_fallback(
    case: OneCase, rng: random.Random
) -> None:
    root, ctx, s = case
    document = _complete_of(root, s, ctx.scope)
    candidates = list(_stated_fields(root_place(root), document, ctx.scope))
    assume(candidates)
    holder, key, obj, left = rng.choice(candidates)
    del holder[key]
    expected = fallback(obj, left, ctx.scope).kind == "none"
    event(f"left out field refused: {expected}")
    where: Step | None = None
    try:
        read_document(root, document, s, ctx=ctx)
    except DocumentError as error:
        if error.rule == "unstated_without_default":
            where = error.path.steps[-1]
    judged()
    assert (where is not None) == expected
    assert where in {None, FieldStep(left.wire)}


type _KeyedList = tuple[Place, list[Json]]


def _keyed_lists(place: Place, document: Json) -> Iterator[_KeyedList]:
    node = place.node
    if isinstance(node, List) and is_list(document):
        if document and key_fields(place):
            yield place, document
        for index, item in enumerate(document):
            yield from _keyed_lists(item_place(place, AtStep(index)), item)
        return
    objects = node_objects(node)
    if is_dict(document) and len(objects) == 1:
        at = Place(place.path, objects[0], place.field)
        for key, value in document.items():
            found = objects[0].by_key(key)
            if found is not None:
                yield from _keyed_lists(field_place(at, found), value)


def _key_only(place: Place, item: Json) -> dict[str, Json] | None:
    body: dict[str, Json] = {}
    renamed = False
    for chain in key_fields(place) or ():
        source, target = item, body
        for step in chain[:-1]:
            source = source.get(step.attr) if is_dict(source) else None
            below = target.setdefault(step.attr, {})
            assert is_dict(below)
            target = below
        leaf = chain[-1]
        part = source.get(leaf.attr) if is_dict(source) else None
        if isinstance(part, str) and not renamed:
            part, renamed = f"{part}x", True
        target[leaf.attr] = part
    return body if renamed else None


@PROPERTY_SETTINGS
@given(cases_of_one(), st.randoms(use_true_random=False))
def test_c1_a_complete_document_with_added_and_dropped_items_read_twice_plans_nothing(
    case: OneCase, rng: random.Random
) -> None:
    root, ctx, s = case
    document = _complete_of(root, s, ctx.scope)
    lists = list(_keyed_lists(root_place(root), document))
    if lists:
        place, items = rng.choice(lists)
        index = rng.randrange(len(items))
        added = _key_only(place, items[index])
        del items[index]
        if added is not None:
            items.append(added)
        event(f"item added: {added is not None}")
    try:
        first = read_document(root, document, s, ctx=ctx)
    except DocumentError as error:
        event(f"document refused: {error.rule}")
        return
    assume(not any(n.rule == "not_idempotent" for n in first.notes))
    judged()
    t = apply(root, plan_edits(root, s, first, ctx.scope), s, ctx.scope)
    again = read_document(root, document, t, ctx=ctx)
    assert plan_edits(root, t, again, ctx.scope) == ()
