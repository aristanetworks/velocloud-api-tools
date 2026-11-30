import ast

from .test_owners import engine_sources

PARSER = {"pyvelo.engine.parsed", "pyvelo.engine.grammar"}
INTERPRETER = {"pyvelo.engine.reading"}
PAIRING = {"pyvelo.engine.pairing"}
DIRECTIVE_KEYS = {"_op", "_position", "_pin", "_exact"}
GRAMMAR_CONSTANTS = {"OP", "POSITION", "PIN", "EXACT", "NEW"}
GRAMMAR_NAMES = GRAMMAR_CONSTANTS | {"op_of", "wanted"}
GRAMMAR_PRIVATE = {"_op_of", "_wanted"}
SELECTOR_NAMES = {"position_of", "written_key", "parsed_key", "is_new", "NEW"}


def _named(node: ast.AST) -> str | None:
    match node:
        case ast.Name(id=name) | ast.alias(name=name) | ast.Attribute(attr=name):
            return name
        case _:
            return None


def test_no_module_but_the_parser_and_the_reading_names_a_directive() -> None:
    found = [
        f"{module}:{node.lineno}"
        for module, source in engine_sources().items()
        if module not in PARSER | INTERPRETER
        for node in ast.walk(ast.parse(source))
        if (isinstance(node, ast.Constant) and node.value in DIRECTIVE_KEYS)
        or (isinstance(node, ast.alias) and node.name in GRAMMAR_NAMES)
        or (isinstance(node, ast.Name) and node.id in GRAMMAR_CONSTANTS)
        or (isinstance(node, ast.Attribute) and node.attr in GRAMMAR_NAMES)
    ]
    assert found == []


def test_no_module_but_the_grammar_names_its_private_directive_readers() -> None:
    found = [
        f"{module}:{getattr(node, 'lineno', 0)}"
        for module, source in engine_sources().items()
        if module != "pyvelo.engine.grammar"
        for node in ast.walk(ast.parse(source))
        if _named(node) in GRAMMAR_PRIVATE
    ]
    assert found == []


def test_no_module_but_the_parser_the_reading_and_pairing_reads_a_selector() -> None:
    found = [
        f"{module}:{getattr(node, 'lineno', 0)}"
        for module, source in engine_sources().items()
        if module not in PARSER | INTERPRETER | PAIRING
        for node in ast.walk(ast.parse(source))
        if _named(node) in SELECTOR_NAMES
        or (isinstance(node, ast.Constant) and node.value == "+")
    ]
    assert found == []


def test_the_reading_reads_no_directive_key_out_of_json() -> None:
    reading = engine_sources()["pyvelo.engine.reading"]
    assert not [
        node
        for node in ast.walk(ast.parse(reading))
        if isinstance(node, ast.Constant) and node.value in DIRECTIVE_KEYS
    ]
