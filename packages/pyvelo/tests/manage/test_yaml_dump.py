from pathlib import PurePosixPath
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.yaml import Dumped, dump_yaml, load_yaml

FILE: Final = PurePosixPath("a.yaml")
TEXTS: Final = st.text() | st.text(alphabet="01eoxE.+-: #'\"\n\r\t\x85\u2028~yn")


@given(st.dictionaries(TEXTS, TEXTS) | st.dictionaries(st.integers(), TEXTS))
def test_what_is_dumped_is_loaded_exactly(document: Dumped) -> None:
    assert load_yaml(dump_yaml({"a": document}), FILE) == {"a": document}


@pytest.mark.parametrize("text", ["1e5", "0o17", "0x1F", "true", "null", "~", "17"])
def test_a_text_that_reads_as_another_type_is_quoted(text: str) -> None:
    assert load_yaml(dump_yaml({"name": text}), FILE) == {"name": text}


def test_a_text_of_several_lines_is_dumped_line_by_line() -> None:
    assert dump_yaml({"b": "one\ntwo\n", "a": 1}) == "b: |\n  one\n  two\na: 1\n"


def test_a_control_character_is_located() -> None:
    with pytest.raises(DocumentError) as refused:
        _ = load_yaml("a: 1\nb: x\x00y\n", FILE)
    assert str(refused.value).startswith("a.yaml:line 2: ")
