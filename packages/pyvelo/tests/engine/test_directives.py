import ast

import pytest

from .test_owners import engine_sources

PARSER = {"pyvelo.engine.parsed", "pyvelo.engine.grammar"}
INTERPRETER = {"pyvelo.engine.reading"}
PAIRING = {"pyvelo.engine.pairing"}
DIRECTIVE_KEYS = {"_op", "_position", "_pin", "_exact"}
GRAMMAR_CONSTANTS = {"OP", "POSITION", "PIN", "EXACT", "NEW"}
GRAMMAR_NAMES = GRAMMAR_CONSTANTS | {"op_of", "wanted"}
GRAMMAR_PRIVATE = {"_op_of", "_wanted"}
CHOICES = "pyvelo.engine.choices"
CHOICES_TABLE_NAMES = {"TABLE", "loaded", "Table", "Option", "Declared", "Expansion"}
SELECTOR_NAMES = {"position_of", "written_key", "parsed_key", "is_new", "NEW"}


def _named(node: ast.AST) -> str | None:
    match node:
        case ast.Name(id=name) | ast.alias(name=name) | ast.Attribute(attr=name):
            return name
        case _:
            return None


def test_a3_no_module_but_the_parser_and_the_reading_names_a_directive() -> None:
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


def test_a3_no_module_but_the_grammar_names_its_private_directive_readers() -> None:
    found = [
        f"{module}:{getattr(node, 'lineno', 0)}"
        for module, source in engine_sources().items()
        if module != "pyvelo.engine.grammar"
        for node in ast.walk(ast.parse(source))
        if _named(node) in GRAMMAR_PRIVATE
    ]
    assert found == []


def test_a3_no_module_but_the_parser_the_reading_and_pairing_reads_a_selector() -> None:
    found = [
        f"{module}:{getattr(node, 'lineno', 0)}"
        for module, source in engine_sources().items()
        if module not in PARSER | INTERPRETER | PAIRING
        for node in ast.walk(ast.parse(source))
        if _named(node) in SELECTOR_NAMES
        or (isinstance(node, ast.Constant) and node.value == "+")
    ]
    assert found == []


def test_a3_the_reading_reads_no_directive_key_out_of_json() -> None:
    reading = engine_sources()["pyvelo.engine.reading"]
    assert not [
        node
        for node in ast.walk(ast.parse(reading))
        if isinstance(node, ast.Constant) and node.value in DIRECTIVE_KEYS
    ]


def choices_table_uses(sources: dict[str, str]) -> list[str]:
    found: list[str] = []
    for module, source in sources.items():
        if module == CHOICES:
            continue
        for node in ast.walk(ast.parse(source)):
            line = f"{module}:{getattr(node, 'lineno', 0)}"
            match node:
                case ast.Constant(value=str(text)) if "choices.json" in text:
                    found.append(line)
                case ast.Attribute(value=ast.Name(id="choices"), attr=name) if (
                    name in CHOICES_TABLE_NAMES or name.startswith("_")
                ):
                    found.append(line)
                case ast.ImportFrom(module=str(origin), names=names) if (
                    origin == CHOICES
                    and any(
                        alias.name in CHOICES_TABLE_NAMES or alias.name.startswith("_")
                        for alias in names
                    )
                ):
                    found.append(line)
                case _:
                    pass
    return found


def test_a3_no_module_but_the_choices_names_its_data_file_or_reads_its_table() -> None:
    assert choices_table_uses(engine_sources()) == []


@pytest.mark.parametrize(
    "source",
    [
        'FILE = "qos/templates/choices.json"',
        "from pyvelo.engine import choices\nrows = choices.TABLE",
        "from pyvelo.engine import choices\ntable = choices._table(place, scope)",
        "from pyvelo.engine.choices import loaded",
    ],
)
def test_a3_the_choices_table_check_finds_a_module_that_opens_it(source: str) -> None:
    assert choices_table_uses({"pyvelo.engine.other": source}) != []
