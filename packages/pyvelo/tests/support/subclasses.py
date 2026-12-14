import importlib
import pkgutil
from types import ModuleType


def import_all(package: ModuleType) -> list[str]:
    names = [
        module.name
        for module in pkgutil.walk_packages(package.__path__, f"{package.__name__}.")
    ]
    for name in names:
        _ = importlib.import_module(name)
    return names


def subclasses[T](cls: type[T]) -> list[type[T]]:
    found: dict[type[T], None] = {}
    pending = [cls]
    while pending:
        for sub in pending.pop().__subclasses__():
            if sub not in found:
                found[sub] = None
                pending.append(sub)
    return list(found)
