import copy
import json
import random
from collections.abc import Iterator
from dataclasses import replace
from uuid import UUID

import pytest
from document_selectors import document_path
from hypothesis import assume, event, example, given, reject, settings
from hypothesis import strategies as st
from pyvelo.client.models.configuration.device_settings.segment import (
    BgpNeighbor,
    SegmentBgp,
)
from pyvelo.client.models.configuration.profile_segments import segment_template
from pyvelo.core.enums import NetworkSegmentType
from pyvelo.core.identity import SegmentIdentity
from pyvelo.engine import choices, export, layers, pairing
from pyvelo.engine.annotations import NewItemId, UsedOnlyWhen
from pyvelo.engine.diff import Add, Edit, Locator, Remove, Set, apply, diff, place_at
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    named,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.fallbacks import baseline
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
    holds_default,
    is_dead,
    is_owned,
    new_item_id_field,
)
from pyvelo.engine.pairing import index_of, item_step, key_fields, value_at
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
    Union,
    Whole,
    check_value,
    node_objects,
    schema_of,
)
from pyvelo.engine.secrets import MASK, is_secret, unreferenced
from pyvelo.engine.segment_ids import segment_of
from pyvelo.engine.stated import stated
from pyvelo.engine.templates import left_out_template
from pyvelo.engine.text import key_text
from pyvelo.engine.validate import off_switches
from ui_bases import ui_segment_entry

from .document_support import PROFILE_QOS, QOS, follows_item_take_over
from .generate import Gen
from .laws import judged
from .strategies import (
    KNOWN_FAILURE_SETTINGS,
    LAW_MODULES,
    PROPERTY_SETTINGS,
    completed,
    documents,
    fields_at,
    fills_its_layer_defaults,
    follows_section_transition,
    paired_profiles,
    patches,
    reachable_edits,
    strip_secrets,
    takes_over_without_a_profile,
)
from .test_names import LAW_NAMES, LOOKUP, StubLookup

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
def _context(
    draw: st.DrawFn, root: Object, scope: Scope, *, profiled: bool = False
) -> Context:
    profile: Value = ABSENT
    if scope.layer == "edge" and (
        profiled or layers.inherits_below(root) or draw(st.booleans())
    ):
        profile = draw(paired_profiles(root))
        event("edge with a profile")
    return Context(scope, profile=profile, names=LOOKUP)


@st.composite
def cases_of_one(draw: st.DrawFn) -> OneCase:
    root, scope = draw(_root_and_scope())
    ctx = draw(_context(root, scope))
    s = strip_secrets(root, draw(documents(root, scope.layer, profile=ctx.profile)))
    return root, ctx, s


@st.composite
def cases_with_patch(draw: st.DrawFn, *, complete: bool = True) -> Case:
    root, ctx, s = draw(cases_of_one())
    for _ in range(_ATTEMPTS):
        d = draw(patches(root, s, ctx.scope, complete=complete, profile=ctx.profile))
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
            and not layers.is_local(place.field, value)
        ):
            found.append(place.path)
        elif isinstance(node, Object) and layers.item_flags_off(node, value):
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
        Context(Scope("edge", "deviceSettings"), profile={}),
        {"lan": {}, "segments": []},
        {"lan": {}, "segments": [], "zscaler": {"config_": {"cloud": "1"}}},
    )


def _new_snmp_config() -> Case:
    return (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Context(Scope("edge", "deviceSettings"), profile={}),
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


def _read_or_refused(
    root: Object, d: Json, s: Json, ctx: Context
) -> Reading | DocumentError:
    try:
        return read_document(root, d, s, ctx=ctx)
    except DocumentError as error:
        return error


def _css_edited(flag: dict[str, Json]) -> Case:
    config: dict[str, Json] = {
        "encryptionAlgorithm": "none",
        "authenticationAlgorithm": "SHA_1",
    }
    css: Json = {"config": {**config, "IPSECPROP": {"lifeTimeSeconds": 2}}, **flag}
    return (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Context(Scope("edge", "deviceSettings")),
        {"segments": [{"segment": {"name": "S0", "type": "REGULAR"}, "css": css}]},
        {"segments": {"S0": {"css": {"config": config}}}},
    )


@PROPERTY_SETTINGS
@example(_inheriting_without_a_profile())
@example(_new_zscaler_config())
@example(_new_snmp_config())
@example(_returns_with_a_site_edit())
@example(_css_edited({}))
@example(_css_edited({"override": False}))
@given(cases_with_patch(complete=False))
def test_c2_every_edit_is_held_by_what_the_document_states(case: Case) -> None:
    root, ctx, s, d = case
    reading = _read_or_refused(root, d, s, ctx)
    if isinstance(reading, DocumentError):
        assert isinstance(ctx.profile, Absent)
        assert takes_over_without_a_profile(root, reading, ctx.scope), reading
        event("a take-over without the profile, refused")
        return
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
    remaining = [
        e
        for e in left
        if not follows_item_take_over(e, before, after, ctx, said=found, held=found)
    ]
    if len(remaining) < len(left):
        event("an inheriting item taken over from its Default")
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
    profile: Json = {"zscaler": {"config": {"cloud": "profile", "enabled": False}}}
    ctx = Context(context.scope, profile=profile)
    doc: Json = {"zscaler": {"config_": {"override": True, "cloud": "example"}}}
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
@given(cases_with_place())
def test_c4_stating_the_held_value_is_no_edit(case: PlaceCase) -> None:
    root, ctx, s, path, held = case
    doc = nest(document_path(root, s, path, ctx.scope), held)
    reading = read_document(root, doc, s, ctx=ctx)
    judged()
    edits = plan_edits(root, s, reading, ctx.scope)
    before = Locator(root, s, ctx.scope)
    after = Locator(root, reading.value, ctx.scope)
    said = stated(root, doc, s, ctx.scope)
    left = [
        e for e in edits if not follows_item_take_over(e, before, after, ctx, said=said)
    ]
    if len(left) < len(edits):
        event("a profile-decided field of an inheriting item takes it over")
    assert left == []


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
def test_c10_a_field_stored_under_two_spellings_exports_the_value_read(
    layer: Layer,
) -> None:
    root = schema_of(SegmentBgp)
    scope = Scope(layer, "deviceSettings")
    s: Json = {"enabled": True, "ASN": "65001", "asn": None}
    exported = named(root, s, scope)
    assert is_dict(exported)
    assert exported["asn"] == "65001"
    reading = read_document(root, exported, s, ctx=Context(scope))
    assert plan_edits(root, s, reading, scope) == ()


@pytest.mark.parametrize(
    "held",
    [{"name": None}, {"logicalId": None}, {"backhaulEdgesAutoSelection": False}],
)
def test_c10_a_default_route_cfg_a_choice_gives_away_exports_and_plans_nothing(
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
    reading = read_document(root, exported, s, ctx=Context(scope))
    assert plan_edits(root, s, reading, scope) == ()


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


def _complete_of(
    root: Object, s: Json, scope: Scope, profile: Value = ABSENT
) -> dict[str, Json]:
    exported = named(root, s, scope, profile=profile)
    assert is_dict(exported)
    return exported


@PROPERTY_SETTINGS
@given(cases_of_one(), st.sampled_from((LAW_NAMES, None)))
def test_c10_the_export_plans_nothing(
    case: OneCase, export_names: StubLookup | None
) -> None:
    root, ctx, s = case
    ctx = replace(ctx, names=LAW_NAMES)
    exported = named(root, s, ctx.scope, names=export_names, profile=ctx.profile)
    if '"application_id": "' in json.dumps(exported):
        event("an application exported by name")
    reading = read_document(root, exported, s, ctx=ctx)
    judged()
    assert plan_edits(root, s, reading, ctx.scope) == ()


type _LeftOut = tuple[dict[str, Json], str, Object, Field, Value, Path]


def _keys_of(place: Place) -> tuple[Field, ...]:
    return tuple(named for chain in key_fields(place) or () for named in chain)


def _stated_fields(
    place: Place,
    document: Json,
    scope: Scope,
    keys: tuple[Field, ...] = (),
    template: Value = ABSENT,
) -> Iterator[tuple[_LeftOut, bool]]:
    objects = node_objects(place.node)
    if is_dict(document) and len(objects) == 1:
        obj = objects[0]
        at = Place(place.path, obj, place.field)
        own = left_out_template(at, scope, document)
        template = template if own is None else own
        flags = layers.flag_fields(obj)
        for key, value in document.items():
            found = obj.by_key(key)
            if found is None:
                continue
            below = found.held_value(template) if is_dict(template) else ABSENT
            there = field_place(at, found)
            chosen = variant(there, value) if is_dict(value) else None
            if not (
                any(found is k for k in keys)
                or layers.is_marker(found)
                or found in flags
                or layers.refused_at(there, scope) is not None
            ):
                whole = isinstance(found.node, Object) or (
                    chosen is not None and isinstance(chosen.node, Object)
                )
                yield (document, key, obj, found, template, there.path), whole
            yield from _stated_fields(there, value, scope, keys, below)
        return
    node = place.node
    if isinstance(node, List) and is_list(document):
        for index, item in enumerate(document):
            at = item_place(place, item_step(place, document, index, scope))
            yield from _stated_fields(at, item, scope, _keys_of(place))
    elif isinstance(node, Map) and is_dict(document):
        for key, item in document.items():
            yield from _stated_fields(entry_place(place, key), item, scope)


def _carries_only_choices(left: _LeftOut) -> bool:
    holder, key, _, found, _, _ = left
    value = holder[key]
    objects = node_objects(found.node)
    return (
        is_dict(value)
        and bool(value)
        and len(objects) == 1
        and all(objects[0].by_key(k) is None for k in value)
    )


def _fallback_value(left: _LeftOut, scope: Scope) -> Value:
    _, _, obj, found, template, _ = left
    if found.annotation(NewItemId) is not None or fixed_record(found) is not None:
        return ABSENT
    fell = baseline(obj, found, template, scope)
    return fell.value if fell.kind == "value" else ABSENT


_ROUTE: dict[str, Json] = {
    "interface": "auto",
    "linkInternalLogicalId": "auto",
    "linkPolicy": "auto",
    "routeCfg": {},
    "routePolicy": "gateway",
    "serviceGroup": "ALL",
    "vlanId": -1,
    "wanlink": "auto",
}
_BACKHAUL_TO_A_DATA_CENTER: Json = {
    "segments": [
        {
            "segment": {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"},
            "rules": [
                {
                    "name": "Business Application",
                    "match": {"classid": 4},
                    "action": {
                        "routePolicy": "auto",
                        "routeType": "edge2Any",
                        "edge2EdgeRouteAction": _ROUTE,
                        "edge2DataCenterRouteAction": _ROUTE,
                        "edge2CloudRouteAction": {
                            **_ROUTE,
                            "routeCfg": {"type": "dataCenter"},
                        },
                    },
                    "ruleLogicalId": "29cf4810-2861-492f-b045-7c007d0afff1",
                }
            ],
        }
    ]
}


@example(
    case=(
        schema_of(MODULE_ROOTS["QOS"]),
        Context(Scope("profile", "QOS")),
        _BACKHAUL_TO_A_DATA_CENTER,
    )
)
@PROPERTY_SETTINGS
@given(cases_of_one())
def test_c12_the_export_states_no_place_at_the_value_it_falls_back_to(
    case: OneCase,
) -> None:
    root, ctx, s = case
    document = named(root, s, ctx.scope, profile=ctx.profile)
    places = [
        (left[5], fell)
        for left, _ in _stated_fields(root_place(root), document, ctx.scope)
        if not _carries_only_choices(left)
        and not isinstance(fell := _fallback_value(left, ctx.scope), Absent)
    ]
    assume(places)
    whole = target(root, document, s, ctx=ctx)
    judged()
    for path, fell in places:
        if _kept_for_a_given_choice(root, s, path, ctx.scope):
            event("a field a given choice needs, kept at its fallback")
            continue
        read = value_at(root, whole, path, scope=ctx.scope)
        assert isinstance(read, Absent) or not same_json(read, fell), path


def _kept_for_a_given_choice(root: Object, s: Json, path: Path, scope: Scope) -> bool:
    steps = path.steps
    for size in range(len(steps) - 1, 0, -1):
        above = Path(steps[:size])
        place = place_at(root, s, above, scope)
        if place is None or not choices.has_table(place, scope):
            continue
        below = tuple(step.wire for step in steps[size:] if isinstance(step, FieldStep))
        if len(below) != len(steps) - size:
            return False
        held = value_at(root, s, above, scope=scope)
        return below in choices.exported(place, scope, held).keeps
    return False


@PROPERTY_SETTINGS
@given(cases_of_one(), st.randoms(use_true_random=False))
def test_c14_a_complete_document_is_refused_where_a_left_out_field_has_no_fallback(
    case: OneCase, rng: random.Random
) -> None:
    root, ctx, s = case
    document = _complete_of(root, s, ctx.scope, ctx.profile)
    candidates = [
        left
        for left, whole in _stated_fields(root_place(root), document, ctx.scope)
        if not whole and fixed_record(left[3]) is None
    ]
    assume(candidates)
    holder, key, obj, left, template, _ = rng.choice(candidates)
    del holder[key]
    expected = baseline(obj, left, template, ctx.scope).kind == "none"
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
    document = _complete_of(root, s, ctx.scope, ctx.profile)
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


def _orphan(place: Place, value: Json, profile: Value, scope: Scope) -> bool:
    if not isinstance(profile, Absent):
        return False
    named = place.field
    if (
        named is not None
        and layers.inherits_here(named, scope)
        and layers.flag_key(named) is not None
    ):
        return not layers.is_local(named, value)
    chosen = variant(place, value)
    return (
        isinstance(place.path.steps[-1], ItemStep)
        and chosen is not None
        and isinstance(chosen.node, Object)
        and layers.inherits_item(chosen.node, value)
    )


def _without_orphans(place: Place, value: Json, profile: Value, scope: Scope) -> Json:
    chosen = variant(place, value)
    node = None if chosen is None else chosen.node
    if chosen is not None and isinstance(node, Object) and is_dict(value):
        kept = dict(value)
        for key, child in object_children(chosen, value):
            if child.field is None:
                continue
            theirs = layers.counterpart(place, profile, FieldStep(key), None, scope)
            if _orphan(child, value[key], theirs, scope):
                del kept[key]
            else:
                kept[key] = _without_orphans(child, value[key], theirs, scope)
        return kept
    if chosen is not None and isinstance(node, List) and is_list(value):
        items: list[Json] = []
        for child, item in _list_items(chosen, node, value, scope):
            step = child.path.steps[-1]
            theirs = layers.counterpart(place, profile, step, item, scope)
            if not _orphan(child, item, theirs, scope):
                items.append(_without_orphans(child, item, theirs, scope))
        return value if isinstance(node.identity, Whole) else items
    return value


@st.composite
def _matching(draw: st.DrawFn, root: Object, ctx: Context) -> Json:
    s = strip_secrets(root, draw(documents(root, ctx.scope.layer, profile=ctx.profile)))
    if ctx.scope.layer == "edge":
        return _without_orphans(root_place(root), s, ctx.profile, ctx.scope)
    return s


@st.composite
def cases_of_two(draw: st.DrawFn) -> Case:
    root, scope = draw(_root_and_scope())
    ctx = draw(_context(root, scope, profiled=True))
    s, s2 = draw(_matching(root, ctx)), draw(_matching(root, ctx))
    if check_value(root, unreferenced(s), scope.layer):
        event("invalid source")
        reject()
    return root, ctx, s, s2


def _kept_as_stored(
    place: Place, obj: Object, named: Field, values: tuple[Value, Value], scope: Scope
) -> bool:
    return (
        is_secret(named)
        or layers.is_marker(named)
        or named.wire in export.derived_flags(place, obj, scope)
        or named.annotation(NewItemId) is not None
        or fixed_record(named) is not None
        or layers.refused_at(field_place(place, named), scope) is not None
        or any(
            not isinstance(v, Absent) and export.unstatable_null(named, v, scope)
            for v in values
        )
    )


def _item_steps(place: Place, items: list[Json], scope: Scope) -> list[Step]:
    return [item_step(place, items, index, scope) for index in range(len(items))]


def _differing_items(
    place: Place, a: list[Json], b: list[Json], scope: Scope, found: list[Path]
) -> None:
    node = place.node
    assert isinstance(node, List)
    steps_a, steps_b = _item_steps(place, a, scope), _item_steps(place, b, scope)
    keyed = not isinstance(node.identity, Whole) and not any(
        isinstance(step, AtStep) for step in (*steps_a, *steps_b)
    )
    if not keyed:
        if len(a) != len(b):
            found.append(place.path)
            return
        for index, (x, y) in enumerate(zip(a, b, strict=True)):
            _differing(item_place(place, AtStep(index)), x, y, scope, found)
        return
    if steps_a != steps_b:
        found.append(place.path)
    by_b = dict(zip(steps_b, b, strict=True))
    for step, x in zip(steps_a, a, strict=True):
        if step in by_b:
            assert isinstance(step, ItemStep)
            _differing(item_place(place, step), x, by_b[step], scope, found)


def _differing_fields(
    place: Place,
    a: dict[str, Json],
    b: dict[str, Json],
    scope: Scope,
    found: list[Path],
) -> None:
    node = place.node
    assert isinstance(node, Object)
    taken = (
        export.profile_taken(place, a, scope) | export.profile_taken(place, b, scope)
        if place.path.steps
        else frozenset[Path]()
    )
    for child in node.fields:
        there = field_place(place, child)
        pair = (child.held_value(a), child.held_value(b))
        if there.path in taken or _kept_as_stored(place, node, child, pair, scope):
            continue
        _differing(there, *pair, scope, found)


def _differing_below(
    place: Place, a: Json, b: Json, scope: Scope, found: list[Path]
) -> None:
    node = place.node
    if isinstance(node, Object) and is_dict(a) and is_dict(b):
        _differing_fields(place, a, b, scope, found)
    elif isinstance(node, List) and is_list(a) and is_list(b):
        _differing_items(place, a, b, scope, found)
    elif isinstance(node, Map) and is_dict(a) and is_dict(b):
        for key in sorted({*a, *b}):
            entry = entry_place(place, _entry_key(place, key))
            _differing(entry, a.get(key, ABSENT), b.get(key, ABSENT), scope, found)
    elif isinstance(node, Tuple) and is_list(a) and is_list(b) and len(a) == len(b):
        for index, (x, y) in enumerate(zip(a, b, strict=True)):
            _differing(tuple_place(place, index), x, y, scope, found)
    else:
        found.append(place.path)


def _differing(
    place: Place, a: Value, b: Value, scope: Scope, found: list[Path]
) -> None:
    if isinstance(a, Absent) and isinstance(b, Absent):
        return
    if isinstance(a, Absent) or isinstance(b, Absent):
        found.append(place.path)
        return
    if same_json(a, b):
        return
    chosen, other = variant(place, a), variant(place, b)
    if chosen is None or other is None or chosen.node is not other.node:
        found.append(place.path)
        return
    _differing_below(chosen, a, b, scope, found)


type _Off = dict[Path, tuple[Object, Field, tuple[tuple[int, str], ...]]]


def _off_places(
    place: Place,
    value: Json,
    scope: Scope,
    holders: tuple[dict[str, Json], ...],
    found: _Off,
) -> None:
    chosen = variant(place, value)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        if scope.layer == "edge" and layers.inherits_item(node, value):
            return
        holders = (*holders, value)
        for named in node.fields:
            switches = off_switches(named, (node, value), holders, scope)
            if switches:
                found[field_place(chosen, named).path] = (node, named, switches)
    for child, item in _below(place, value, scope):
        if child.path not in found:
            _off_places(child, item, scope, holders, found)


def differing_places(root: Object, scope: Scope, a: Json, b: Json) -> list[Path]:
    found: list[Path] = []
    _differing(root_place(root), a, b, scope, found)
    return found


type _DrawnSegment = tuple[object, object, str]


def _segments_drawn(document: Value) -> Iterator[_DrawnSegment]:
    held = document.get("segments") if is_dict(document) else None
    for entry in held if is_list(held) else []:
        meta = entry.get("segment") if is_dict(entry) else None
        if is_dict(meta):
            kind = meta.get("type")
            yield (
                segment_of(meta),
                meta.get("name"),
                kind if isinstance(kind, str) else "REGULAR",
            )


def _drawn_names(*documents: Value) -> StubLookup | None:
    found: dict[int, tuple[str, str]] = {}
    drawn = [segment for document in documents for segment in _segments_drawn(document)]
    for number, name, kind in drawn:
        if not isinstance(number, int) or not isinstance(name, str):
            event("names: a segment without an id or a name")
            return None
        if found.setdefault(number, (name, kind)) != (name, kind):
            event("names: one segment id with two names or types")
            return None
    folded = [name.casefold() for name, _ in found.values()]
    if len(set(folded)) != len(folded):
        event("names: one segment name with two ids")
        return None
    if any(kind not in NetworkSegmentType for _, kind in found.values()):
        event("names: an unknown segment type")
        return None
    segments = (
        SegmentIdentity(
            name,
            number,
            10_000 + number,
            UUID(int=2**64 + number),
            NetworkSegmentType(kind),
        )
        for number, (name, kind) in found.items()
    )
    others = (i for i in LAW_NAMES.known if not isinstance(i, SegmentIdentity))
    return StubLookup(*segments, *others, tables=LAW_NAMES.tables)


def _holds_a_mask(document: Json) -> bool:
    if is_dict(document):
        return any(_holds_a_mask(item) for item in document.values())
    if is_list(document):
        return any(_holds_a_mask(item) for item in document)
    return document == MASK


@pytest.mark.xfail(
    strict=True,
    reason=(
        "open: the diff counts as changes an edge's inheriting copy against an "
        "absent section, a stored null against an absent or profile-equal "
        "value, a left-out field against its template value or the Default "
        "its parent object gives, and a segment's logical id against none"
    ),
)
@KNOWN_FAILURE_SETTINGS
@given(cases_of_two(), st.sampled_from(("by name", "by id")))
def test_c11_an_export_applied_elsewhere_rebuilds_the_source(
    case: Case, stated: str
) -> None:
    root, ctx, s, s2 = case
    names = None
    if stated == "by name":
        names = _drawn_names(ctx.profile, s, s2)
        assume(names is not None)
    ctx = replace(ctx, names=names)
    exported = named(root, s, ctx.scope, names=ctx.names, profile=ctx.profile)
    assume(not _holds_a_mask(exported))
    t = target(root, exported, s2, ctx=ctx)
    result = apply(root, diff(root, s2, t, ctx.scope), s2, ctx.scope)
    judged()
    judged_at = differing_places(root, ctx.scope, s, result)
    planned = [
        edit
        for edit in plan_edits(root, result, Reading(s), ctx.scope)
        if any(is_prefix(at, edit.path) or is_prefix(edit.path, at) for at in judged_at)
    ]
    assert planned == [], planned


type _Switchable = tuple[dict[str, Json], str, tuple[tuple[str, ...], ...]]


def _switched_by(
    obj: Object, wire: str, above: int, depth: int = 0
) -> tuple[tuple[str, ...], ...]:
    def by(named: Field) -> bool:
        return any(
            isinstance(used, UsedOnlyWhen)
            and used.section
            and used.field == wire
            and used.above == above
            and used.values == (True,)
            for used in named.annotations
        )

    if depth == above:
        return tuple((f.attr,) for f in obj.fields if by(f))
    return tuple(
        (f.attr, *under)
        for f in obj.fields
        for inner in node_objects(f.node)
        for under in _switched_by(inner, wire, above, depth + 1)
    )


def _switchable(document: Json, scope: Scope, root: Object) -> list[_Switchable]:
    found: dict[tuple[int, str], _Switchable] = {}
    for left, _ in _stated_fields(root_place(root), document, scope):
        holder, _, obj, _, _, _ = left
        for switch in obj.fields:
            under = (
                *_switched_by(obj, switch.wire, 0),
                *_switched_by(obj, switch.wire, 1),
            )
            if under:
                found[id(holder), switch.wire] = (holder, switch.attr, under)
    return list(found.values())


def _segment_keys(stored: Json) -> dict[str, Json]:
    held = stored.get("segments") if is_dict(stored) else None
    numbers = [
        number
        for segment in (held if is_list(held) else [])
        if is_dict(segment)
        and "vpn" in segment
        and isinstance(number := segment_of(segment.get("segment")), int)
    ]
    return {"segments": [{"segment": {"segment_id": n}} for n in numbers]}


def _states_a_hub_flag_off(document: dict[str, Json], rng: random.Random) -> bool:
    held = document.get("segments")
    found = held if is_list(held) else list(held.values()) if is_dict(held) else []
    segments = [segment for segment in found if is_dict(segment)]
    if not segments:
        return False
    vpn = rng.choice(segments).setdefault("vpn", {})
    if not is_dict(vpn):
        return False
    if rng.random() < 0.5:
        hubs = vpn.setdefault("hub_edges", {})
        if not is_dict(hubs):
            return False
        hubs["enabled"] = False
        hubs.pop("vpn_hubs", None)
        return True
    vpn["edge_to_edge"] = False
    detail = vpn.get("edge_to_edge_detail")
    if is_dict(detail):
        detail.pop("vpn_hubs", None)
    return True


def _pop(holder: dict[str, Json], under: tuple[str, ...]) -> None:
    *steps, last = under
    for step in steps:
        inner = holder.get(step)
        if not is_dict(inner):
            return
        holder = inner
    holder.pop(last, None)


def _section_switched(named: Field) -> bool:
    return any(
        isinstance(used, UsedOnlyWhen) and used.section for used in named.annotations
    )


def _writable_switch(place: Place, scope: Scope, seen: frozenset[type]) -> bool:
    match place.node:
        case Object() as node if node.cls not in seen:
            seen = seen | {node.cls}
            open_places = [
                (f, here)
                for f in node.fields
                if layers.refused_at(here := field_place(place, f), scope) is None
            ]
            return any(_section_switched(f) for f, _ in open_places) or any(
                _writable_switch(here, scope, seen) for _, here in open_places
            )
        case List():
            return _writable_switch(item_place(place, AtStep(0)), scope, seen)
        case Map():
            return _writable_switch(entry_place(place, "k"), scope, seen)
        case Tuple(items):
            return any(
                _writable_switch(tuple_place(place, i), scope, seen)
                for i in range(len(items))
            )
        case Union(items):
            return any(
                _writable_switch(Place(place.path, n, place.field), scope, seen)
                for n in items
            )
        case _:
            return False


_SWITCHED_SCOPES: tuple[tuple[str, Layer], ...] = tuple(
    (module, layer)
    for module in LAW_MODULES
    for layer in _LAYERS
    if _writable_switch(
        root_place(schema_of(MODULE_ROOTS[module])), Scope(layer, module), frozenset()
    )
)


@st.composite
def cases_with_switches(draw: st.DrawFn) -> Case:
    module, layer = draw(st.sampled_from(_SWITCHED_SCOPES))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    ctx = draw(_context(root, scope))
    s = _with_a_segment(
        module,
        layer,
        strip_secrets(root, draw(documents(root, layer, profile=ctx.profile))),
    )
    edited = draw(reachable_edits(root, s, scope))
    s2 = strip_secrets(root, completed(root, edited, scope, s))
    return root, ctx, s, _with_stored_hubs(draw, _with_a_segment(module, layer, s2))


_GLOBAL: dict[str, Json] = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}


def _with_a_segment(module: str, layer: Layer, stored: Json) -> Json:
    if not is_dict(stored) or stored.get("segments"):
        return stored
    entry = ui_segment_entry(module, _GLOBAL, layer=layer)
    return {**stored, "segments": [entry]}


_STALE_HUB: Json = {
    "name": "hub",
    "type": "edgeHub",
    "logicalId": "00000000-0000-4000-9000-0000000000aa",
}


def _with_stored_hubs(draw: st.DrawFn, stored: Json) -> Json:
    segments = stored.get("segments") if is_dict(stored) else None
    if not is_list(segments) or not segments:
        return stored
    held_vpn = any(is_dict(segment) and "vpn" in segment for segment in segments)
    if held_vpn and draw(st.integers(0, 3)) == 0:
        return stored
    value = copy_json(stored)
    assert is_dict(value)
    held = value["segments"]
    assert is_list(held)
    segment = held[draw(st.integers(0, len(held) - 1))]
    if not is_dict(segment):
        return stored
    vpn = segment.setdefault("vpn", {})
    if not is_dict(vpn):
        return stored
    on = draw(st.booleans())
    if draw(st.booleans()):
        vpn["edgeToEdgeHub"] = {"enabled": on, "vpnHubs": [_STALE_HUB]}
    else:
        detail = vpn.setdefault("edgeToEdgeDetail", {})
        if not is_dict(detail):
            return stored
        vpn["edgeToEdge"] = on
        detail["vpnHubs"] = [_STALE_HUB]
    event("stored hubs planted")
    return value


def _holds_baseline(
    root: Object, value: Json, path: Path, at: tuple[Object, Field], scope: Scope
) -> bool:
    obj, named = at
    fell = baseline(obj, named, ABSENT, scope)
    found = pairing.place_at(root, value, path, scope=scope)
    read = ABSENT if found is None else found[1]
    if fell.kind == "absent":
        return isinstance(read, Absent)
    if (
        fell.kind != "value"
        or isinstance(read, Absent)
        or export.unstatable_null(named, read, scope)
    ):
        return True
    return same_json(read, fell.value) or (
        found is not None
        and same_json(fell.value, default_of(named, scope))
        and holds_default(found[0], read, scope)
    )


def _touches(places: frozenset[Path], path: Path) -> bool:
    return any(is_prefix(path, p) or is_prefix(p, path) for p in places)


@PROPERTY_SETTINGS
@given(cases_with_switches(), st.randoms(use_true_random=False))
def test_c13_a_hub_list_under_its_off_flag_reads_empty(
    case: Case, rng: random.Random
) -> None:
    root, ctx, s, s2 = case
    form = rng.choice(("complete", "patch", "flag only"))
    document = (
        _segment_keys(s2)
        if form == "flag only"
        else _complete_of(root, s, ctx.scope, ctx.profile)
    )
    complete = form == "complete"
    if form == "patch":
        del document["_form"]
    event(f"form: {form}")
    if (form == "flag only" or rng.random() < 0.5) and _states_a_hub_flag_off(
        document, rng
    ):
        event("a hub flag stated off")
    candidates = _switchable(document, ctx.scope, root)
    if candidates and rng.random() < 0.5:
        holder, switch, under = rng.choice(candidates)
        event(f"switched off: {switch}")
        holder[switch] = False
        for hidden in under:
            _pop(holder, hidden)
    if not complete and candidates and rng.random() < 0.5:
        holder, switch, _ = rng.choice(candidates)
        if holder.pop(switch, None) is not None:
            event("a switch left unstated")
    try:
        t = target(root, document, s2, ctx=ctx)
    except DocumentError as error:
        event(f"document refused: {error.rule}")
        reject()
    judged()
    found = stated(root, document, s2, ctx.scope)
    off: _Off = {}
    _off_places(root_place(root), t, ctx.scope, (), off)
    cleared = [
        (path, obj, field)
        for path, (obj, field, switches) in off.items()
        if not _touches(found.places, path)
        and (
            complete
            or any(
                Path((*path.steps[: -1 - above], FieldStep(wire))) in found.places
                for above, wire in switches
            )
        )
    ]
    assume(cleared)
    event(f"judged: {'complete' if complete else 'patch stating the switch'}")
    for path, obj, field in cleared:
        assert _holds_baseline(root, t, path, (obj, field), ctx.scope), path


@settings(max_examples=40, derandomize=True, deadline=None, database=None)
@given(cases_with_switches())
def test_switch_cases_store_a_hub_section_to_switch(case: Case) -> None:
    held = case[3].get("segments") if is_dict(case[3]) else None
    segments = held if is_list(held) else []
    assert any(is_dict(s) and "vpn" in s for s in segments)
