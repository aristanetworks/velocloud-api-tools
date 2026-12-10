import itertools
from typing import cast

import ui_bases
from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.engine import layers
from pyvelo.engine.annotations import Dead
from pyvelo.engine.diff import (
    Add,
    Edit,
    Locator,
    Move,
    Remove,
    Replace,
    Set,
)
from pyvelo.engine.document import (
    Context,
    DocumentError,
    nest,
    read_document,
    target,
)
from pyvelo.engine.export import identity_paths
from pyvelo.engine.grammar import parse, wire_json
from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    same_json,
)
from pyvelo.engine.normalize import default_of
from pyvelo.engine.pairing import holding, item_step, key_of, selection
from pyvelo.engine.parsed import (
    Choice,
    Fields,
    Items,
    ItemStatement,
    Pin,
    Stated,
    Statement,
)
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    field_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.schema import List, Object, schema_of
from pyvelo.engine.stated import StatedPlaces
from pyvelo.engine.templates import (
    item_copy_base,
    item_own_wires,
    taken_over_row,
    template_for,
)

QOS = schema_of(QosData)
FIREWALL = schema_of(FirewallData)
PROFILE_QOS = Scope(layer="profile", module="QOS")
EDGE_QOS = Scope(layer="edge", module="QOS")
PROFILE_FW = Scope(layer="profile", module="firewall")
EDGE_FW = Scope(layer="edge", module="firewall")


def _segment(*rules: dict[str, Json]) -> dict[str, Json]:
    descriptor: dict[str, Json] = {"segmentId": 0, "name": "Global Segment"}
    entry = ui_bases.ui_segment_entry("QOS", descriptor)
    entry["rules"] = list(rules)
    return entry


def qos(*rules: dict[str, Json]) -> Json:
    return ui_bases.ui_module("QOS", [_segment(*rules)])


def _rules_path() -> Path:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    step = item_step(segments, [_segment()], 0, PROFILE_QOS)
    return Path((FieldStep("segments"), step, FieldStep("rules")))


RULES = _rules_path()


def rules_place() -> Place:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    return field_place(segment, segment.node.field("rules"))


def qos_rule_place() -> Place:
    return item_place(rules_place(), AtStep(0))


QOS_RULE = cast("Object", qos_rule_place().node)


def is_qos_rule(node: object) -> bool:
    return isinstance(node, Object) and node.cls is QOS_RULE.cls


def rules_of(value: Json) -> list[Json]:
    assert isinstance(value, dict)
    segments = value["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert isinstance(segment, dict)
    rules = segment["rules"]
    assert isinstance(rules, list)
    return rules


def over(template: Json, given: Json) -> Json:
    if is_dict(template) and is_dict(given):
        merged = {k: copy_json(v) for k, v in template.items()}
        for key, value in given.items():
            merged[key] = over(merged[key], value) if key in merged else value
        return merged
    return given


def built_rule(rule: dict[str, Json], scope: Scope = PROFILE_QOS) -> dict[str, Json]:
    template = template_for(item_place(rules_place(), AtStep(0)), scope)
    assert not isinstance(template, Absent)
    return cast("dict[str, Json]", over(template, rule))


ROUTES = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction", "edge2CloudRouteAction")


def stored(scope: Scope, **choice: Json) -> dict[str, Json]:
    document = nest(RULES, {"Web": {"_op": "add", "match": {"appid": 5}, **choice}})
    (added,) = rules_of(read_document(QOS, document, qos(), ctx=Context(scope)).value)
    assert is_dict(added)
    return added


def layout(
    rule: dict[str, Json], edge: str, center: str, cloud: str
) -> dict[str, Json]:
    held = copy_json(rule)
    action = held["action"]
    assert is_dict(action)
    for route, policy in zip(ROUTES, (edge, center, cloud), strict=True):
        found = action[route]
        assert is_dict(found)
        found["routePolicy"] = policy
    return held


def numbered(scope: Scope) -> Context:
    ids = itertools.count()
    return Context(scope, new_id=lambda _: f"00000000-0000-4000-9000-{next(ids):012d}")


def sequential(scope: Scope, held: Json, *docs: Json) -> Json:
    here, ctx = held, numbered(scope)
    for doc in docs:
        here = target(QOS, doc, here, ctx=ctx)
    return here


def css_config(*configs: Json) -> Json:
    segments: list[Json] = [
        {"segment": {"name": name}, "css": {"override": True, "config": config}}
        for name, config in zip("abcdefgh", configs, strict=False)
    ]
    return {"segments": segments}


def with_segment(value: Json, **extra: Json) -> Json:
    assert is_dict(value)
    segments = cast("list[dict[str, Json]]", value["segments"])
    return {**value, "segments": [{**segments[0], **extra}, *segments[1:]]}


COS_MAPPING: Json = {
    "transactional": {
        "high": {"value": 21, "ratelimit": False},
        "normal": {"value": 7, "ratelimit": False},
        "low": {"value": 1, "ratelimit": False},
    }
}


def firewall_default(wire: str) -> dict[str, Json]:
    section = FIREWALL.by_wire_or_key[wire].node
    assert isinstance(section, Object)
    dead = {f.wire for f in section.fields if f.annotation(Dead) is not None}
    found = cast("dict[str, Json]", module_template_value("firewall", wire))
    return {k: v for k, v in found.items() if k not in dead}


def _profile_item(where: Path, before: Locator, ctx: Context) -> Value:
    profile: Value = ctx.profile
    parent = root_place(before.root)
    path = parent.path
    for step in where.steps:
        path = path.child(step)
        item = before.value_at(path)
        profile = layers.counterpart(
            parent, profile, step, None if isinstance(item, Absent) else item, ctx.scope
        )
        chosen = _place_at(before, parent, path, profile)
        if isinstance(profile, Absent) or chosen is None:
            return ABSENT
        parent = chosen
    return profile


def _place_at(
    before: Locator, parent: Place, path: Path, profile: Value
) -> Place | None:
    found = before.place_at(path)
    step = path.steps[-1]
    if found is not None or not isinstance(parent.node, List) or not is_dict(profile):
        return found
    if not isinstance(step, ItemStep | AtStep):
        return None
    return variant(item_place(parent, step), profile)


def _taken_over(path: Path, before: Locator, after: Locator) -> Place | None:
    here = before.place_at(path)
    if here is None or here.field is not None or not isinstance(here.node, Object):
        return None
    old, new = before.value_at(path), after.value_at(path)
    if not layers.item_flags_off(here.node, old) or not is_dict(new):
        return None
    return None if layers.item_flags_off(here.node, new) else here


def _moved_to(edit: Edit, after: Locator) -> tuple[Path, Value]:
    match edit:
        case Set() | Replace():
            return edit.path, edit.after
        case Add():
            return edit.path, after.value_at(edit.path)
        case Move() | Remove():
            listed = Path(edit.path.steps[:-1])
            return listed, after.value_at(listed)


def _agrees(base: Value, value: Value, path: Path, held: StatedPlaces | None) -> bool:
    if same_json(base, value):
        return True
    if held is None:
        return False
    if is_dict(base) and is_dict(value):
        return all(
            _agrees(
                base.get(key, ABSENT),
                value.get(key, ABSENT),
                path.child(FieldStep(key)),
                held,
            )
            for key in {*base, *value}
        )
    return held.says(path)


def _dotted(steps: tuple[object, ...]) -> str:
    wires: list[str] = []
    for step in steps:
        if not isinstance(step, FieldStep):
            break
        wires.append(step.wire)
    return ".".join(wires)


def _stated_under(here: Place, said: StatedPlaces) -> frozenset[str]:
    depth = len(here.path.steps)
    paths = said.places | said.created | said.items | said.lists | said.false_flags
    return frozenset(
        found
        for p in paths
        if len(p.steps) > depth
        and p.steps[:depth] == here.path.steps
        and (found := _dotted(p.steps[depth:]))
    )


def _exempt(here: Place, before: Locator, scope: Scope, by: Value) -> frozenset[str]:
    obj = cast("Object", here.node)
    depth = len(here.path.steps)
    listed = before.place_at(Path(here.path.steps[:-1]))
    old = before.value_at(here.path)
    identity = (
        frozenset()
        if listed is None or not is_dict(old)
        else identity_paths(listed, here, old)
    )
    return frozenset(
        {f.wire for f in layers.flag_fields(obj)}
        | item_own_wires(here, scope, by)
        | {
            f.wire
            for f in obj.fields
            if f.required and isinstance(default_of(f, scope), Absent)
        }
        | {_dotted(p.steps[depth:]) for p in identity}
    )


def _decided_by(here: Place, before: Locator, ctx: Context) -> Json:
    profile = _profile_item(here.path, before, ctx)
    return profile if is_dict(profile) else cast("Json", before.value_at(here.path))


def _warranted(
    here: Place, said: StatedPlaces, before: Locator, after: Locator, ctx: Context
) -> bool:
    obj = cast("Object", here.node)
    new = cast("Json", after.value_at(here.path))
    dotted = _stated_under(here, said)
    flags = [f.wire for f in layers.flag_fields(obj) if f.wire in dotted]
    if flags:
        return is_dict(new) and any(new.get(wire) is True for wire in flags)
    by = layers.with_switches(obj, _decided_by(here, before, ctx), new, dotted)
    exempt = _exempt(here, before, ctx.scope, by)
    return any(
        d.split(".")[0] not in exempt
        and d not in exempt
        and layers.profile_decides(obj, d, by)
        for d in dotted
    )


def _copy_base(
    here: Place, said: StatedPlaces, after: Locator, old: Value, scope: Scope
) -> dict[str, Json]:
    new = cast("Json", after.value_at(here.path))
    return _switched_base(here, old, new, _stated_under(here, said), scope)


def _switched_base(
    here: Place, old: Value, new: Json, dotted: frozenset[str], scope: Scope
) -> dict[str, Json]:
    obj = cast("Object", here.node)
    base = item_copy_base(here, old, scope)
    by = layers.with_switches(obj, base, new, dotted)
    return base if by == base else item_copy_base(here, old, scope, by=by)


def follows_item_take_over(  # noqa: PLR0913 (the trigger and the held values differ)
    edit: Edit,
    before: Locator,
    after: Locator,
    ctx: Context,
    *,
    said: StatedPlaces,
    held: StatedPlaces | None = None,
) -> bool:
    if ctx.scope.layer != "edge":
        return False
    path, value = _moved_to(edit, after)
    steps = path.steps
    for end in range(len(steps), 0, -1):
        here = _taken_over(Path(steps[:end]), before, after)
        if here is None:
            continue
        if not _warranted(here, said, before, after, ctx):
            return False
        old = before.value_at(here.path)
        base = _copy_base(here, said, after, old, ctx.scope)
        inner = Path(steps[end:])
        node = cast("Object", here.node)
        return _agrees(
            Locator(node, base, ctx.scope).value_at(inner), value, path, held
        )
    return False


def _reset_list(
    root: Object, path: Path, s: Json, ctx: Context
) -> tuple[Locator, Place, Path] | None:
    before = Locator(root, s, ctx.scope)
    steps = path.steps
    for end in range(len(steps) - 1, 0, -1):
        here = before.place_at(Path(steps[:end]))
        listed = before.place_at(Path(steps[: end - 1]))
        if here is None and listed is not None:
            profile = _profile_item(Path(steps[:end]), before, ctx)
            here = _place_at(before, listed, Path(steps[:end]), profile)
        if here is None or here.field is not None or not isinstance(here.node, Object):
            continue
        inner = Path(steps[end:])
        dotted = _dotted(inner.steps)
        old = before.value_at(here.path)
        taken = layers.item_flags_off(here.node, old) or (
            isinstance(old, Absent)
            and bool(layers.flag_fields(here.node))
            and is_dict(_profile_item(here.path, before, ctx))
        )
        if len(dotted.split(".")) != len(inner.steps) or not taken:
            return None
        by = _decided_by(here, before, ctx)
        if dotted.split(".")[0] in _exempt(
            here, before, ctx.scope, by
        ) or not layers.profile_decides(here.node, dotted, by):
            return None
        return before, here, inner
    return None


def _selects(here: Place, item: Value, inner: Path, text: str, scope: Scope) -> bool:
    if not is_dict(item):
        return False
    copy = Locator(cast("Object", here.node), item, scope)
    listed, items = copy.place_at(inner), copy.value_at(inner)
    return (
        listed is not None
        and isinstance(items, list)
        and bool(selection(listed, items, text, scope).positions)
    )


def anchors_an_inheriting_copy(
    root: Object, error: DocumentError, s: Json, ctx: Context
) -> bool:
    anchor = error.data.get("anchor")
    if (
        error.rule != "anchor"
        or ctx.scope.layer != "edge"
        or not isinstance(anchor, str)
    ):
        return False
    found = _reset_list(root, Path(error.path.steps[:-1]), s, ctx)
    if found is None:
        return False
    before, here, inner = found
    old = before.value_at(here.path)
    if not layers.item_flags_off(cast("Object", here.node), old):
        return False
    base = item_copy_base(here, old, ctx.scope)
    return not _selects(here, base, inner, anchor, ctx.scope)


def _drops_an_entry(  # noqa: PLR0913 (a delete names the entry it may drop)
    here: Place,
    base: Value,
    held: Value,
    inner: Path,
    scope: Scope,
    *,
    deleted: str | None,
) -> bool:
    if not is_dict(held):
        return False
    node = cast("Object", here.node)
    copy = Locator(node, held, scope)
    listed, items = copy.place_at(inner), copy.value_at(inner)
    if listed is None or not isinstance(items, list):
        return False
    kept = Locator(node, base, scope).value_at(inner) if is_dict(base) else ABSENT
    kept_items = kept if isinstance(kept, list) else []
    for item in items:
        if deleted is not None and selection(listed, [item], deleted, scope).positions:
            continue
        key = key_of(listed, item, scope)
        if key is None or not holding(listed, kept_items, key, scope):
            return True
    return False


def _statement_at(
    root: Object, doc: Json, path: Path, before: Locator, ctx: Context
) -> Statement | ItemStatement | None:
    found: Statement | ItemStatement | None = parse(root, doc, ctx.scope).body
    for end, step in enumerate(path.steps, 1):
        body = _unwrapped(found.body if isinstance(found, ItemStatement) else found)
        if isinstance(step, FieldStep) and isinstance(body, Fields):
            found = next(
                (
                    e.value
                    for e in body.stated
                    if isinstance(e, Stated) and e.field.wire == step.wire
                ),
                None,
            )
        elif isinstance(step, ItemStep) and isinstance(body, Items):
            found = _item_statement(body, Path(path.steps[:end]), before, ctx)
        else:
            return None
    return found


def _unwrapped(found: Statement | None) -> Statement | None:
    while isinstance(found, Pin | Choice):
        found = found.value if isinstance(found, Pin) else found.readings[0][1]
    return found


def _item_statement(
    listed: Items, at: Path, before: Locator, ctx: Context
) -> ItemStatement | None:
    place = before.place_at(Path(at.steps[:-1]))
    held = (before.value_at(at), _profile_item(at, before, ctx))
    for entry in listed.entries:
        if (
            isinstance(entry, ItemStatement)
            and place is not None
            and any(
                is_dict(v)
                and selection(place, [v], entry.selector.text, ctx.scope).positions
                for v in held
            )
        ):
            return entry
    return None


def _taken_base(
    root: Object, doc: Json, here: Place, before: Locator, ctx: Context
) -> dict[str, Json] | None:
    old = before.value_at(here.path)
    if isinstance(old, Absent):
        return cast(
            "dict[str, Json]",
            taken_over_row(
                here, cast("Json", _profile_item(here.path, before, ctx)), ctx.scope
            ),
        )
    stated_item = _statement_at(root, doc, here.path, before, ctx)
    body = (
        _unwrapped(stated_item.body) if isinstance(stated_item, ItemStatement) else None
    )
    if body is None:
        return None
    switches = frozenset(layers.keep_switches(cast("Object", here.node)))
    return _switched_base(here, old, wire_json(body), switches, ctx.scope)


def states_an_entry_a_take_over_resets(
    root: Object, error: DocumentError, s: Json, ctx: Context, doc: Json
) -> bool:
    entry = error.data.get("entry")
    if (
        error.rule != "reset_by_take_over"
        or ctx.scope.layer != "edge"
        or not isinstance(entry, str)
    ):
        return False
    listed = Path(error.path.steps[:-1])
    found = _reset_list(root, listed, s, ctx)
    if found is None:
        return False
    before, here, inner = found
    base = _taken_base(root, doc, here, before, ctx)
    stated_list = _statement_at(root, doc, listed, before, ctx)
    if base is None or not isinstance(stated_list, Items):
        return False
    named = next(
        (
            e
            for e in stated_list.entries
            if isinstance(e, ItemStatement) and e.selector.text == entry
        ),
        None,
    )
    deleted = entry if named is not None and named.op == "delete" else None
    old = before.value_at(here.path)
    copies = (old, _profile_item(here.path, before, ctx))
    return any(
        _drops_an_entry(here, base, held, inner, ctx.scope, deleted=deleted)
        for held in copies
    )
