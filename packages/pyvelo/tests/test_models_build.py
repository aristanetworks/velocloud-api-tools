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
the package and of the tests, and finds each one that names something a module
binds only under that guard, wherever it is declared.
"""

import ast
import importlib
import itertools
import pkgutil
from collections.abc import Iterable, Iterator
from pathlib import Path
from types import ModuleType
from typing import TypeIs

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


def _is_guard(node: ast.stmt) -> TypeIs[ast.If]:
    if not isinstance(node, ast.If):
        return False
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
    return names


def _guarded_names(tree: ast.Module) -> set[str]:
    guards = [node for node in tree.body if _is_guard(node)]
    at_runtime = [node for node in tree.body if not _is_guard(node)]
    at_runtime += [node for guard in guards for node in guard.orelse]
    return _names_bound(n for guard in guards for n in guard.body) - _names_bound(
        at_runtime
    )


def _read_late(tree: ast.Module) -> Iterator[ast.expr]:
    for node in ast.walk(tree):
        if isinstance(node, ast.TypeAlias):
            yield node.value
        if not isinstance(
            node, (ast.TypeAlias, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue
        for parameter in node.type_params:
            if isinstance(parameter, ast.TypeVar) and parameter.bound is not None:
                yield parameter.bound
            if (
                isinstance(parameter, (ast.TypeVar, ast.ParamSpec, ast.TypeVarTuple))
                and parameter.default_value is not None
            ):
                yield parameter.default_value


def _guarded_names_read_late(path: Path) -> list[str]:
    tree = ast.parse(path.read_text())
    guarded = _guarded_names(tree)
    return sorted(
        {
            f"{path}:{name.lineno} {name.id}"
            for expression in _read_late(tree)
            for name in ast.walk(expression)
            if isinstance(name, ast.Name) and name.id in guarded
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
