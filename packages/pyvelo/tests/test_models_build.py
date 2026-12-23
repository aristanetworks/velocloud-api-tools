"""Every pydantic model in pyvelo builds with the imports its module has at runtime.

ruff moves an import used only in annotations under ``if TYPE_CHECKING:``,
unless the class it serves derives from a base listed in pyproject.toml's
``runtime-evaluated-base-classes``. A model whose base is missing from that list
can lose an import its fields need, and fail only when it is first built. This
test builds every model, and each generic model once per constraint of its type
parameters, so such a model fails here.

A ``type`` alias and the bound, constraints and default of a type parameter
are evaluated only when they are first read, so one that names an import kept
under ``if TYPE_CHECKING:`` fails then too. The second test reads those declared
at module level or on a class and its methods. It does not reach one declared
inside a function body or on an ``@overload`` signature.
"""

import importlib
import itertools
import pkgutil
from types import FunctionType, ModuleType
from typing import ParamSpec, TypeAliasType, TypeVar, TypeVarTuple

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


type _Deferred = TypeAliasType | TypeVar | ParamSpec | TypeVarTuple


def _deferred() -> dict[str, _Deferred]:
    found: dict[str, _Deferred] = {}
    entered: set[type] = set()

    def collect(namespace: dict[str, object], module: str, prefix: str) -> None:
        for name, value in namespace.items():
            target = (
                value.__func__
                if isinstance(value, (classmethod, staticmethod))
                else value
            )
            if getattr(target, "__module__", None) != module:
                continue
            label = f"{prefix}.{name}"
            if isinstance(target, TypeAliasType):
                found[label] = target
            if isinstance(target, (type, FunctionType, TypeAliasType)):
                for parameter in target.__type_params__:
                    found[f"{label}[{parameter.__name__}]"] = parameter
            if isinstance(target, type) and target not in entered:
                entered.add(target)
                collect(dict(vars(target)), module, label)

    for module in _modules():
        collect(dict(vars(module)), module.__name__, module.__name__)
    return found


@pytest.mark.parametrize(
    "deferred", [pytest.param(value, id=label) for label, value in _deferred().items()]
)
def test_the_alias_or_type_parameter_evaluates(deferred: _Deferred) -> None:
    if isinstance(deferred, TypeAliasType):
        assert deferred.__value__ is not None
        return
    _ = deferred.__default__
    if isinstance(deferred, TypeVar):
        _ = (deferred.__bound__, deferred.__constraints__)
