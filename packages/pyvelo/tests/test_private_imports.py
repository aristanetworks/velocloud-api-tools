"""No source file of the package writes ``from m import _name``.

It reads each file's imports and so does not see an attribute access such as
``module._x``, an ``import module`` followed by a use of its private name, or an
import made at run time.
"""

import ast
import pathlib

import pyvelo


def private_imports(path: pathlib.Path) -> list[str]:
    """``file: name`` for each ``from module import _name`` in the file at *path*."""
    found: list[str] = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom):
            found.extend(
                f"{path.name}: {alias.name}"
                for alias in node.names
                if alias.name.startswith("_") and not alias.name.startswith("__")
            )
    return found


def test_no_module_imports_a_private_name() -> None:
    files = sorted(pathlib.Path(pyvelo.__path__[0]).rglob("*.py"))
    assert len(files) > 100
    assert [name for path in files for name in private_imports(path)] == []
