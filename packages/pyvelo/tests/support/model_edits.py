import ast
import functools
from dataclasses import dataclass
from typing import Literal, final, override

from pydantic import BaseModel
from pyvelo.engine.schema import ROOTS, List, Map, Node, Object, Tuple, schema_of
from pyvelo.engine.schema import Union as UnionNode

type Kind = Literal["assign", "delete", "list", "item", "intent"]

OPENERS = frozenset({"edit", "edit_one", "edit_configuration"})
MUTATORS = frozenset(
    {
        "append",
        "insert",
        "extend",
        "remove",
        "pop",
        "clear",
        "sort",
        "reverse",
        "update",
    }
)
INTENTS = frozenset(
    {"set_local", "inherit", "localize", "get_or_create_segment", "add_segment_entry"}
)
KEPT_ROOTS = frozenset({"self", "cls", "monkeypatch", "getattr"})
UNTYPED = frozenset({"Any", "Json", "Value"})


@dataclass(frozen=True)
class EditSite:
    file: str
    line: int
    kind: Kind


def _nodes_below(node: Node, seen: set[type]) -> list[Object]:
    match node:
        case Object() if node.cls not in seen:
            seen.add(node.cls)
            return [node] + [o for f in node.fields for o in _nodes_below(f.node, seen)]
        case List():
            return _nodes_below(node.item, seen)
        case Map():
            return _nodes_below(node.value, seen)
        case Tuple():
            return [o for n in node.items for o in _nodes_below(n, seen)]
        case UnionNode():
            return [o for n in node.variants for o in _nodes_below(n, seen)]
        case _:
            return []


@functools.cache
def field_names() -> tuple[frozenset[str], frozenset[str]]:
    seen: set[type] = set()
    fields = [
        f
        for root in ROOTS
        for o in _nodes_below(schema_of(root), seen)
        for f in o.fields
    ]
    collections = (List, Tuple, Map)
    return (
        frozenset(f.attr for f in fields),
        frozenset(f.attr for f in fields if isinstance(f.node, collections)),
    )


@functools.cache
def _model_names() -> frozenset[str]:
    seen: set[type] = set()
    held = [o.cls for root in ROOTS for o in _nodes_below(schema_of(root), seen)]
    return frozenset(
        c.__name__ for cls in held for c in cls.__mro__ if issubclass(c, BaseModel)
    )


def _class_name(expr: ast.expr | None) -> str | None:
    match expr:
        case ast.Name():
            return expr.id
        case ast.Attribute():
            return expr.attr
        case ast.Constant(value=str() as text):
            return _class_name(ast.parse(text, mode="eval").body)
        case _:
            return None


def _unmodelled(name: str | None) -> bool:
    return (
        name is not None
        and name[:1].isupper()
        and name not in UNTYPED
        and name not in _model_names()
    )


def _made(call: ast.Call) -> str | None:
    if _called(call) == "cast" and call.args:
        return _class_name(call.args[0])
    return _class_name(call.func)


def _imported(tree: ast.Module) -> frozenset[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.asname or a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            found.update(a.asname or a.name for a in node.names)
    return frozenset(found)


def _root(expr: ast.expr) -> str | None:
    while isinstance(expr, ast.Attribute | ast.Subscript | ast.Call):
        expr = expr.func if isinstance(expr, ast.Call) else expr.value
    return expr.id if isinstance(expr, ast.Name) else None


def _tail(expr: ast.expr) -> str | None:
    return expr.attr if isinstance(expr, ast.Attribute) else None


def _called(expr: ast.expr | None) -> str | None:
    if not isinstance(expr, ast.Call):
        return None
    func = expr.func
    return func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)


def _bound(target: ast.expr) -> list[str]:
    match target:
        case ast.Name():
            return [target.id]
        case ast.Tuple() | ast.List():
            return [n for t in target.elts for n in _bound(t)]
        case ast.Starred():
            return _bound(target.value)
        case _:
            return []


type _Def = ast.FunctionDef | ast.AsyncFunctionDef


def _opens(fn: _Def, openers: frozenset[str]) -> bool:
    inner = list(ast.walk(fn))
    if any(isinstance(n, ast.Return) and _called(n.value) in openers for n in inner):
        return True
    yields = any(isinstance(n, ast.Yield | ast.YieldFrom) for n in inner)
    return yields and any(
        isinstance(n, ast.With | ast.AsyncWith)
        and any(_called(i.context_expr) in openers for i in n.items)
        for n in inner
    )


def draft_openers(source: str, known: frozenset[str] = OPENERS) -> frozenset[str]:
    tree = ast.parse(source)
    defs = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    found = known | OPENERS
    while True:
        more = found | {d.name for d in defs if _opens(d, found)}
        if more == found:
            return found
        found = more


@final
class _Scan(ast.NodeVisitor):
    def __init__(
        self, file: str, openers: frozenset[str], imported: frozenset[str]
    ) -> None:
        self.file = file
        self.openers = openers
        self.imported = imported
        self.names, self.collections = field_names()
        self.sites: list[EditSite] = []
        self.drafting = 0
        self.drafted: set[str] = set()
        self.unmodelled: set[str] = set()

    def _found(self, node: ast.AST, kind: Kind) -> None:
        self.sites.append(EditSite(self.file, getattr(node, "lineno", 0), kind))

    def _outside(self, receiver: ast.expr, owner: ast.expr | None) -> bool:
        root = _root(receiver)
        return not (
            self.drafting
            or root in KEPT_ROOTS
            or root in self.drafted
            or (isinstance(owner, ast.Name) and owner.id in self.unmodelled)
            or (isinstance(receiver, ast.Name) and receiver.id in self.imported)
        )

    def _held(self, receiver: ast.expr) -> bool:
        while isinstance(receiver, ast.Subscript):
            receiver = receiver.value
        owner = receiver.value if isinstance(receiver, ast.Attribute) else None
        return self._outside(receiver, owner)

    def _target(self, target: ast.expr, *, deleting: bool) -> None:
        match target:
            case ast.Tuple() | ast.List():
                for t in target.elts:
                    self._target(t, deleting=deleting)
            case ast.Starred():
                self._target(target.value, deleting=deleting)
            case ast.Attribute() if target.attr in self.names and self._outside(
                target.value, target.value
            ):
                self._found(target, "delete" if deleting else "assign")
            case ast.Subscript() if _tail(
                target.value
            ) in self.collections and self._held(target.value):
                self._found(target, "item")
            case _:
                pass

    def _bind(self, targets: list[ast.expr], value: ast.expr | None) -> None:
        names = [n for t in targets for n in _bound(t)]
        if value is not None and _root(value) in self.drafted:
            self.drafted.update(names)
        elif isinstance(value, ast.Call) and _unmodelled(_made(value)):
            self.unmodelled.update(names)

    def _scope(self, node: _Def) -> None:
        outer = set(self.drafted), set(self.unmodelled)
        args = node.args
        for arg in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
            name = _class_name(arg.annotation)
            if name == "Draft":
                self.drafted.add(arg.arg)
            elif _unmodelled(name):
                self.unmodelled.add(arg.arg)
        self.generic_visit(node)
        self.drafted, self.unmodelled = outer

    @override
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._scope(node)

    @override
    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._scope(node)

    def _with(self, node: ast.With | ast.AsyncWith) -> None:
        opened = [i for i in node.items if _called(i.context_expr) in self.openers]
        refused = len(node.body) == 1 and any(
            _called(i.context_expr) == "raises" for i in node.items
        )
        if not (opened or refused):
            self.generic_visit(node)
            return
        for item in opened:
            if item.optional_vars is not None:
                self.drafted.update(_bound(item.optional_vars))
        self.drafting += 1
        for stmt in node.body:
            self.visit(stmt)
        self.drafting -= 1

    @override
    def visit_With(self, node: ast.With) -> None:
        self._with(node)

    @override
    def visit_AsyncWith(self, node: ast.AsyncWith) -> None:
        self._with(node)

    @override
    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._target(target, deleting=False)
        self._bind(node.targets, node.value)
        self.generic_visit(node)

    @override
    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._target(node.target, deleting=False)
        self._bind([node.target], node.value)
        self.generic_visit(node)

    @override
    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._target(node.target, deleting=False)
        self.generic_visit(node)

    @override
    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self._target(target, deleting=True)
        self.generic_visit(node)

    def _for(self, node: ast.For | ast.AsyncFor) -> None:
        self._bind([node.target], node.iter)
        self.generic_visit(node)

    @override
    def visit_For(self, node: ast.For) -> None:
        self._for(node)

    @override
    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._for(node)

    @override
    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute) and self._held(func.value):
            if func.attr in MUTATORS and _tail(func.value) in self.collections:
                self._found(node, "list")
            elif func.attr in INTENTS:
                self._found(node, "intent")
        self.generic_visit(node)


def static_edits(
    source: str, file: str, openers: frozenset[str] = OPENERS
) -> list[EditSite]:
    tree = ast.parse(source)
    scan = _Scan(file, draft_openers(source, openers), _imported(tree))
    scan.visit(tree)
    return sorted(scan.sites, key=lambda s: s.line)
