import json
from collections import Counter
from collections.abc import Mapping

from pyvelo.engine import choices, layers, legacy
from pyvelo.engine.diff import Edit, Move, Set, diff
from pyvelo.engine.document import Context, DocumentError, compose, target
from pyvelo.engine.json import Absent, Json
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object
from pyvelo.engine.stated import stated

from tests.engine.strategies import (  # pyright: ignore[reportImplicitRelativeImport]
    fields_at,
)
from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
    lasting_ids,
)

SEEN: Counter[str] = Counter()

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
