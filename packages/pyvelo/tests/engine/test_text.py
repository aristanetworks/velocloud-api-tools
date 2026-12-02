import ast
from pathlib import Path

import pyvelo.engine.text
from pyvelo.engine.text import (
    Bracket,
    Name,
    Position,
    parse_tokens,
    render_tokens,
)


def test_text_imports_nothing_of_pyvelo() -> None:
    source = Path(pyvelo.engine.text.__file__).read_text()
    tree = ast.parse(source)
    imported = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {
        node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    }
    assert not any(name.startswith("pyvelo") for name in imported)


def test_tokens_render_as_rebase_paths_do() -> None:
    tokens = (
        Name("segments"),
        Bracket("Corp.Guest v2"),
        Name("rules"),
        Bracket("r1"),
        Name("port"),
    )
    assert render_tokens(tokens) == 'segments["Corp.Guest v2"].rules[r1].port'
    assert parse_tokens('segments["Corp.Guest v2"].rules[r1].port') == tokens


def test_a_composite_key_and_a_position() -> None:
    tokens = (
        Name("static"),
        Bracket(("10.0.0.0", "24", "192.168.1.1", "GE3")),
        Name("x"),
        Position(0),
    )
    assert render_tokens(tokens) == 'static["10.0.0.0","24","192.168.1.1",GE3].x[#0]'
    assert parse_tokens(render_tokens(tokens)) == tokens
