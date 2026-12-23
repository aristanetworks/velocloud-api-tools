"""Every pydantic model in pyvelo builds with the imports its module has at runtime.

ruff moves an import used only in annotations under ``if TYPE_CHECKING:``,
unless the class it serves derives from a base listed in pyproject.toml's
``runtime-evaluated-base-classes``. A model whose base is missing from that list
can lose an import its fields need, and fail only when it is first built. This
test builds every model, and each generic model once per constraint of its type
parameters, so such a model fails here.

A ``type`` alias and the bound, constraints and default of a type parameter
are evaluated only when they are first read, so one that names an import kept
under ``if TYPE_CHECKING:`` fails then too. The second test reads the source of
the package and of the tests, and finds each one, wherever it is declared, that
names something its module binds only under a module-level guard. An alias
declared inside the guard is never read at runtime and is left alone.
"""

import ast
import importlib
import itertools
import pkgutil
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import NamedTuple

import pytest
import pyvelo
from pydantic import BaseModel


def _modules() -> list[ModuleType]:
    names = [m.name for m in pkgutil.walk_packages(pyvelo.__path__, "pyvelo.")]
    return [pyvelo, *(importlib.import_module(name) for name in names)]


def _models() -> list[type[BaseModel]]:
    found: dict[type[BaseModel], None] = {}

    def collect(namespace: dict[str, object], module: str) -> None:
        for value in list(namespace.values()):
            if (
                isinstance(value, type)
                and issubclass(value, BaseModel)
                and value.__module__ == module
                and value not in found
            ):
                found[value] = None
                collect(dict(vars(value)), module)

    for module in _modules():
        collect(dict(vars(module)), module.__name__)
    for cls in list(found):
        parameters = cls.__pydantic_generic_metadata__["parameters"]
        choices: list[tuple[object, ...]] = [
            p.__constraints__ or ((p.__bound__,) if p.__bound__ else (object,))
            for p in parameters
        ]
        if not choices:
            continue
        for args in itertools.product(*choices):
            found[cls[args]] = None
    return sorted(found, key=lambda c: f"{c.__module__}.{c.__qualname__}")


@pytest.mark.parametrize(
    "model", _models(), ids=lambda c: f"{c.__module__}.{c.__qualname__}"
)
def test_the_model_builds(model: type[BaseModel]) -> None:
    _ = model.model_rebuild(force=True)
    assert model.__pydantic_complete__


def _is_guard(node: ast.If) -> bool:
    test = node.test
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _names_bound(statements: Iterable[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for node in statements:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update((a.asname or a.name).partition(".")[0] for a in node.names)
        elif isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            names.add(node.name)
        elif isinstance(node, ast.TypeAlias):
            names.add(node.name.id)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            names.update(
                name.id
                for target in targets
                for name in ast.walk(target)
                if isinstance(name, ast.Name)
            )
        elif isinstance(node, ast.If) and not _is_guard(node):
            names |= _names_bound([*node.body, *node.orelse])
        elif isinstance(node, ast.Try):
            handled = [s for handler in node.handlers for s in handler.body]
            names |= _names_bound([*node.body, *handled, *node.orelse, *node.finalbody])
    return names


class _Split(NamedTuple):
    guarded: list[ast.stmt]
    at_runtime: list[ast.stmt]


def _split(tree: ast.Module) -> _Split:
    guards = [n for n in tree.body if isinstance(n, ast.If) and _is_guard(n)]
    at_runtime = [node for node in tree.body if node not in guards]
    at_runtime += [node for guard in guards for node in guard.orelse]
    return _Split([node for guard in guards for node in guard.body], at_runtime)


class _ReadLate(NamedTuple):
    expression: ast.expr
    parameters: frozenset[str]


def _read_late(statements: Iterable[ast.stmt]) -> Iterator[_ReadLate]:
    for node in (n for statement in statements for n in ast.walk(statement)):
        if not isinstance(
            node, (ast.TypeAlias, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue
        declared = [
            p
            for p in node.type_params
            if isinstance(p, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple))
        ]
        parameters = frozenset(p.name for p in declared)
        if isinstance(node, ast.TypeAlias):
            yield _ReadLate(node.value, parameters)
        for parameter in declared:
            if isinstance(parameter, ast.TypeVar) and parameter.bound is not None:
                yield _ReadLate(parameter.bound, parameters)
            if parameter.default_value is not None:
                yield _ReadLate(parameter.default_value, parameters)


def _guarded_names_read_late(path: Path) -> list[str]:
    split = _split(ast.parse(path.read_text()))
    guarded = _names_bound(split.guarded) - _names_bound(split.at_runtime)
    return sorted(
        {
            f"{path}:{name.lineno} {name.id}"
            for late in _read_late(split.at_runtime)
            for name in ast.walk(late.expression)
            if isinstance(name, ast.Name) and name.id in guarded - late.parameters
        }
    )


def test_no_alias_or_type_parameter_names_a_type_checking_only_import() -> None:
    roots = (Path(pyvelo.__file__).parent, Path(__file__).parent)
    found = [
        hit
        for root in roots
        for path in sorted(root.rglob("*.py"))
        for hit in _guarded_names_read_late(path)
    ]
    assert found == []
