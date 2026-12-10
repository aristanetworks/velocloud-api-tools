import ast
import importlib.util
from pathlib import Path

import pyvelo
from pyvelo import resolvers

CORE = Path(pyvelo.__file__).parent / "core"


def test_resolvers_package_exports_framework_and_resolvers() -> None:
    for name in resolvers.__all__:
        assert hasattr(resolvers, name)


def test_config_no_longer_holds_resolver_modules() -> None:
    assert importlib.util.find_spec("pyvelo.config.resolver") is None
    assert importlib.util.find_spec("pyvelo.config.resolvers") is None


def test_core_modules_do_not_import_resolvers() -> None:
    modules = sorted(CORE.rglob("*.py"))
    assert modules
    importers: list[str] = []
    for module in modules:
        for node in ast.walk(ast.parse(module.read_text())):
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
                names += [f"{node.module}.{alias.name}" for alias in node.names]
            else:
                continue
            if any(
                n == "pyvelo.resolvers" or n.startswith("pyvelo.resolvers.")
                for n in names
            ):
                importers.append(str(module.relative_to(CORE)))
    assert importers == []
