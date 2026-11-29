from pyvelo.engine.annotations import Flag, Layering, LayerKind, Member, Presence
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
from pyvelo.engine.normalize import default_of, strip_owned
from pyvelo.engine.pairing import alt_of, index_of, key_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Step
from pyvelo.engine.places import Layer, Place, Scope, variant
from pyvelo.engine.schema import Field, Group, List, Object

_PRESENCE = Presence()


def kind(field: Field | None) -> LayerKind:
    found = None if field is None else field.annotation(Layering)
    return "structural" if found is None else found.kind


def _encoding(field: Field) -> Presence | Flag:
    found = field.annotation(Layering)
    if found is None or found.encoding is None:
        return _PRESENCE
    return found.encoding


def writable(field: Field, layer: Layer | None) -> bool:
    if layer is None:
        return True
    match kind(field):
        case "profile_only":
            return layer != "edge"
        case "edge_only":
            return layer != "profile"
        case "unconverted":
            return False
        case _:
            return True


def inherits_here(field: Field, scope: Scope) -> bool:
    return kind(field) == "inheritable" and scope.layer == "edge"


def _flag_key(field: Field, flag: Flag) -> str:
    if isinstance(field.node, Object):
        try:
            return field.node.field(flag.flag).wire
        except KeyError:
            return flag.flag
    return flag.flag


def is_local(field: Field, edge: Value) -> bool:
    encoding = _encoding(field)
    if isinstance(encoding, Flag):
        return is_dict(edge) and edge.get(_flag_key(field, encoding)) is True
    if isinstance(edge, Absent):
        return False
    return not (edge is None and encoding.null_inherits)


def _kept(field: Field, edge: Value) -> bool:
    encoding = _encoding(field)
    return isinstance(encoding, Flag) and encoding.presence_wins and is_dict(edge)


def _without_flag(field: Field, value: Value) -> Value:
    encoding = _encoding(field)
    if not isinstance(encoding, Flag) or not is_dict(value):
        return copy_json(value)
    key = _flag_key(field, encoding)
    return {k: copy_json(v) for k, v in value.items() if k != key}


def _display_default(field: Field, scope: Scope) -> Value:
    return default_of(field, Scope("profile", scope.module))


def runs_with(field: Field, edge: Value, profile: Value, scope: Scope) -> Value:
    if is_local(field, edge) or _kept(field, edge):
        return _without_flag(field, edge)
    if not isinstance(profile, Absent):
        return _without_flag(field, profile)
    return _without_flag(field, _display_default(field, scope))


def inherit(field: Field, edge: Value) -> Value:
    encoding = _encoding(field)
    if not isinstance(encoding, Flag):
        return ABSENT
    if encoding.inherit_as is not None:
        return copy_json(encoding.inherit_as)
    # VCO: a present object on a presence_wins field is run with whatever its flag says
    if encoding.presence_wins or not is_dict(edge):
        return ABSENT
    return {**copy_json(edge), _flag_key(field, encoding): False}


def make_local(field: Field, value: Json) -> Json:
    encoding = _encoding(field)
    if isinstance(encoding, Flag) and is_dict(value):
        return {**copy_json(value), _flag_key(field, encoding): True}
    return copy_json(value)


def localize_base(place: Place, edge: Value, profile: Value, scope: Scope) -> Json:
    field = place.field
    if field is not None and is_dict(edge) and _kept(field, edge):
        return copy_json(edge)
    if not isinstance(profile, Absent):
        return strip_owned(place, profile, scope)
    default = ABSENT if field is None else _display_default(field, scope)
    if not isinstance(default, Absent):
        return strip_owned(place, default, scope)
    return {}


def group_of(obj: Object, field: Field) -> Group | None:
    member = field.annotation(Member)
    if member is None:
        return None
    return next((g for g in obj.groups if g.name == member.group), None)


def _paired(place: Place, items: list[Json], edge_item: Json, scope: Scope) -> Value:
    alt = alt_of(place, edge_item, scope)
    if alt is not None:
        for item in items:
            if same_json(alt_of(place, item, scope), alt):
                return item
    key = key_of(place, edge_item, scope)
    if key is None:
        return ABSENT
    open_items = [
        item for item in items if alt is None or alt_of(place, item, scope) is None
    ]
    index = index_of(place, open_items, key, scope)
    return ABSENT if index is None else open_items[index]


def _item(
    place: Place, profile: list[Json], step: Step, edge_item: Json | None, scope: Scope
) -> Value:
    if edge_item is not None:
        return _paired(place, profile, edge_item, scope)
    if isinstance(step, ItemStep):
        index = index_of(place, profile, step.key, scope)
        return ABSENT if index is None else profile[index]
    return ABSENT


def _field_value(place: Place, profile: dict[str, Json], wire: str) -> Value:
    field = place.node.by_key(wire) if isinstance(place.node, Object) else None
    keys = (wire,) if field is None else (field.wire, *field.keys)
    return next((profile[k] for k in keys if k in profile), ABSENT)


def profile_counterpart(
    place: Place, profile: Value, step: Step, edge_item: Json | None, scope: Scope
) -> Value:
    if isinstance(profile, Absent):
        return ABSENT
    chosen = variant(place, profile) or place
    match step:
        case FieldStep(wire) if is_dict(profile):
            return copy_json(_field_value(chosen, profile, wire))
        case EntryStep(key) if is_dict(profile):
            return copy_json(profile.get(str(key), ABSENT))
        case ItemStep() | AtStep() if is_list(profile) and isinstance(
            chosen.node, List
        ):
            return copy_json(_item(chosen, profile, step, edge_item, scope))
        case _:
            return ABSENT
