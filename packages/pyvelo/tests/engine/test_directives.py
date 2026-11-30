import ast

from .test_owners import engine_sources

PARSER = {"pyvelo.engine.parsed", "pyvelo.engine.grammar"}
INTERPRETER = {"pyvelo.engine.reading"}
DIRECTIVE_KEYS = {"_op", "_position", "_pin"}
GRAMMAR_CONSTANTS = {"OP", "POSITION", "PIN", "NEW"}
GRAMMAR_NAMES = GRAMMAR_CONSTANTS | {"op_of", "unpinned", "wanted"}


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


def test_the_reading_reads_no_directive_key_out_of_json() -> None:
    reading = engine_sources()["pyvelo.engine.reading"]
    assert not [
        node
        for node in ast.walk(ast.parse(reading))
        if isinstance(node, ast.Constant) and node.value in DIRECTIVE_KEYS
    ]
