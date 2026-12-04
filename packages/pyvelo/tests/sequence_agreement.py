import json
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import cast

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.annotations import NewItemId
from pyvelo.engine.diff import Edit, Move, Set, diff
from pyvelo.engine.document import Context, DocumentError, compose, target
from pyvelo.engine.json import Absent, Json, is_dict, is_list
from pyvelo.engine.pairing import alt_of, key_of
from pyvelo.engine.paths import AtStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import List, Map, Object, Tuple
from pyvelo.engine.stated import stated
from pyvelo.engine.text import KeyScalar, key_text

from tests.engine.strategies import (  # pyright: ignore[reportImplicitRelativeImport]
    fields_at,
)

SEEN: Counter[str] = Counter()

NEW_ID = "<new>"
_UNSCOPED = Scope()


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


def _alts(place: Place, value: Json, at: str) -> Iterator[tuple[str, KeyScalar]]:
    chosen = variant(place, value)
    listed = chosen is not None and isinstance(chosen.node, List) and is_list(value)
    for key, child in _children(place, value):
        below = _child(value, key)
        label = key
        if listed:
            alt = alt_of(cast("Place", chosen), below, _UNSCOPED)
            named = key_of(cast("Place", chosen), below, _UNSCOPED)
            label = key if named is None else key_text(named)
            if alt is not None:
                yield f"{at}[{label}]", alt
        yield from _alts(child, below, f"{at}/{label}")


def lasting_ids(root: Object, before: Json, value: Json) -> dict[str, KeyScalar]:
    known = {alt for _, alt in _alts(root_place(root), before, "")}
    return {at: alt for at, alt in _alts(root_place(root), value, "") if alt in known}


AGREE = "agree"


def _read(root: Object, ctx: Context, s: Json, *docs: Json) -> Json | str:
    here = s
    try:
        for doc in docs:
            here = target(root, doc, here, ctx=ctx)
    except DocumentError as error:
        return error.rule
    return blank_new_ids(root, s, here)


def _is_flag(root: Object, edit: Edit) -> bool:
    if not edit.path.steps:
        return False
    holders = fields_at(root, Path(edit.path.steps[:-1]))
    named = fields_at(root, edit.path)
    return any(
        f in legacy.flag_fields(h.node)
        for h in holders
        if isinstance(h.node, Object)
        for f in named
    )


def _inheritable(root: Object, edit: Edit) -> bool:
    return any(
        layers.kind(f) == "inheritable"
        for end in range(1, len(edit.path.steps) + 1)
        for f in fields_at(root, Path(edit.path.steps[:end]))
    )


def _chosen(
    root: Object, ctx: Context, s: Json, docs: tuple[Json, Json]
) -> tuple[set[Path], set[Path]]:
    exact: set[Path] = set()
    wholes: set[Path] = set()
    p, q = docs
    for doc, held in ((p, s), (q, target(root, p, s, ctx=ctx))):
        for choice in stated(root, doc, held, ctx.scope).chosen:
            reach = choices.reach(choice.place, ctx.scope, choice.fields, choice.held)
            exact |= reach.places | set(reach.fills) | reach.emptied
            wholes |= reach.places
    return exact, wholes


def _at_choices(chosen: tuple[set[Path], set[Path]], edits: tuple[Edit, ...]) -> bool:
    exact, wholes = chosen
    return bool(exact) and all(
        e.path in exact or any(e.path.steps[: len(w.steps)] == w.steps for w in wholes)
        for e in edits
    )


def _cause(
    root: Object,
    ctx: Context,
    s: Json,
    docs: tuple[Json, Json],
    edits: tuple[Edit, ...],
) -> str:
    if all(isinstance(e, Set) and _is_flag(root, e) for e in edits):
        return "a legacy override flag"
    if _at_choices(_chosen(root, ctx, s, docs), edits):
        return "a choice read once"
    if all(_inheritable(root, e) for e in edits):
        return "an inheritable field"
    if all(isinstance(e, Move) for e in edits):
        return "the order of a list"
    return "other: " + ", ".join(sorted({type(e).__name__ for e in edits}))


def judged(root: Object, ctx: Context, s: Json, p: Json, q: Json) -> str:
    try:
        composed = compose(root, p, q)
    except DocumentError as error:
        return f"composition refused: {error.rule}"
    in_turn = _read(root, ctx, s, p, q)
    once = _read(root, ctx, s, composed)
    if isinstance(in_turn, str):
        return f"the levels in turn refused: {in_turn}"
    if isinstance(once, str):
        return f"the composition read once refused: {once}"
    edits = diff(root, in_turn, once, ctx.scope)
    if edits:
        return _cause(root, ctx, s, (p, q), edits)
    if lasting_ids(root, s, in_turn) != lasting_ids(root, s, once):
        return "a lasting ID"
    return AGREE


def record(root: Object, ctx: Context, s: Json, p: Json, q: Json) -> None:
    profiled = "" if isinstance(ctx.profile, Absent) else " (with a profile)"
    SEEN[f"{ctx.scope.module}{profiled}: {judged(root, ctx, s, p, q)}"] += 1


BRACKETING = "bracketing "


def bracketing(scope: Scope, outcome: str) -> None:
    SEEN[f"{BRACKETING}{scope.module}: {outcome}"] += 1


def report_of(seen: Mapping[str, int]) -> dict[str, object]:
    causes: Counter[str] = Counter()
    brackets: Counter[str] = Counter()
    for key, n in seen.items():
        if key.startswith(BRACKETING):
            brackets[key.partition(": ")[2]] += n
            continue
        causes[key.partition(": ")[2]] += n
    judged_ = sum(
        n
        for cause, n in causes.items()
        if not cause.startswith(("composition refused", "the levels in turn"))
    )
    agreed = causes[AGREE]
    return {
        "pairs": sum(causes.values()),
        "judged": judged_,
        "agreed": agreed,
        "share": round(agreed / judged_, 4) if judged_ else None,
        "causes": dict(causes.most_common()),
        "by_module": dict(
            sorted((k, n) for k, n in seen.items() if not k.startswith(BRACKETING))
        ),
        "bracketings": dict(brackets.most_common()),
        "bracketings_by_module": dict(
            sorted(
                (k.removeprefix(BRACKETING), n)
                for k, n in seen.items()
                if k.startswith(BRACKETING)
            )
        ),
    }


def summary_line(report: Mapping[str, object]) -> str:
    return (
        f"sequence agreement: {report['agreed']} of {report['judged']} judged pairs "
        "read alike (see .pytest_cache/sequence-agreement-report.json)"
    )


def dumps(seen: Mapping[str, int]) -> str:
    return json.dumps(dict(seen))


def loads(text: str) -> Counter[str]:
    return Counter(json.loads(text))
