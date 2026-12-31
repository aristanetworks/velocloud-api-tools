import re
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


@pytest.mark.parametrize("key", ["10", "'10'", '"10"', "&k 10", "!!int '10'"])
def test_a_number_key_is_read_as_its_text(key: str) -> None:
    assert load_yaml(f"{key}: a\n", FILE, text_keys=True) == {"10": "a"}


OTHER_FORM: Final = (
    "is a number in another form; write 10, or put it in quotes if it is a name"
)
NOT_TEXT: Final = "is not text; put it in quotes if it is a name"


@pytest.mark.parametrize(
    ("key", "message"),
    [
        ("0x0a", OTHER_FORM),
        ("010", OTHER_FORM),
        ("+10", OTHER_FORM),
        ("-10", NOT_TEXT),
        ("1.5", NOT_TEXT),
        ("true", NOT_TEXT),
        ("null", NOT_TEXT),
    ],
)
def test_a_key_that_is_no_plain_number_or_text_is_refused(
    key: str, message: str
) -> None:
    refusal = re.escape(f"f.yaml:line 1: the key {key} {message}")
    with pytest.raises(DocumentError, match=refusal):
        load_yaml(f"{key}: a\n", PurePosixPath("f.yaml"), text_keys=True)


def test_an_empty_key_is_refused_as_empty() -> None:
    with pytest.raises(DocumentError) as refused:
        load_yaml("?\n: a\n", FILE, text_keys=True)
    assert str(refused.value) == f"a.yaml:line 1: an empty key {NOT_TEXT}"


@pytest.mark.parametrize(
    ("text", "text_keys"), [("'': a\n'': b\n", True), ("?\n: a\n?\n: b\n", False)]
)
def test_an_empty_key_given_twice_is_refused_as_empty(
    text: str, *, text_keys: bool
) -> None:
    with pytest.raises(DocumentError) as refused:
        load_yaml(text, FILE, text_keys=text_keys)
    assert str(refused.value).endswith(": duplicate empty key")


def test_number_keys_at_every_depth_are_read_as_text() -> None:
    read = load_yaml("a: {0: [{20: 30}]}\n", FILE, text_keys=True)
    assert read == {"a": {"0": [{"20": 30}]}}


def test_a_number_value_reused_as_a_key_stays_a_number() -> None:
    read = load_yaml("a: &id 10\nb: {*id : c}\n", FILE, text_keys=True)
    assert read == {"a": 10, "b": {"10": "c"}}


def test_a_number_key_and_its_quoted_form_are_one_key_twice() -> None:
    with pytest.raises(DocumentError, match="line 2: duplicate key 10"):
        load_yaml("10: a\n'10': b\n", FILE, text_keys=True)


def test_number_keys_stay_numbers_unless_text_is_asked_for() -> None:
    assert load_yaml("10: a\n", FILE) == {10: "a"}
