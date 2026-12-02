import os
import re
from pathlib import Path

from pyvelo.engine.schema import ROOTS, schema_of

from .schema_support import declaration_lines

GOLDEN = Path(__file__).parent / "golden" / "declarations.txt"


def test_declarations_match_the_golden_table() -> None:
    lines = declaration_lines(ROOTS)
    if os.environ.get("PYVELO_UPDATE_GOLDEN") == "1":
        _ = GOLDEN.write_text("\n".join(lines) + "\n")
    assert GOLDEN.read_text().splitlines() == lines


def test_declarations_are_deterministic() -> None:
    first = declaration_lines(ROOTS)
    schema_of.cache_clear()
    assert declaration_lines(ROOTS) == first
    assert not any(
        re.search(r"0x[0-9a-f]{6,}|<lambda> at|line \d+", line) for line in first
    )
