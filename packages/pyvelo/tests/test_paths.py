"""Path / Key: structured, unambiguous change locations."""

import copy
import pickle
import random

import pytest
from pyvelo.core.path import Key, Path, PathPart, key_text

EXAMPLES: list[tuple[tuple[PathPart, ...], str]] = [
    ((), ""),
    (("a",), "a"),
    (("a", "b_2"), "a.b_2"),
    (("_x",), "_x"),
    (("segments", Key("A")), "segments[A]"),
    (("rules", Key("allow-all")), "rules[allow-all]"),
    (("rules", Key("_r1")), "rules[_r1]"),
    (("rules", Key("1st-rule")), "rules[1st-rule]"),
    (("segments", Key("Global Segment")), 'segments["Global Segment"]'),
    (("segments", Key("Corp.Guest v2"), "rules"), 'segments["Corp.Guest v2"].rules'),
    (("segments", Key("0")), 'segments["0"]'),
    (("segments", Key("007")), 'segments["007"]'),
    (("segments", Key(0)), "segments[0]"),
    (("segments", Key(123), "x"), "segments[123].x"),
    (("segments", Key(-5)), "segments[-5]"),
    (("rules", Key("a]b")), 'rules["a]b"]'),
    (("rules", Key("[")), 'rules["["]'),
    (("rules", Key("a,b")), 'rules["a,b"]'),
    (("rules", Key('q"uote')), 'rules["q\\"uote"]'),
    (("rules", Key("back\\slash")), 'rules["back\\\\slash"]'),
    (("rules", Key("two\nlines")), 'rules["two\\nlines"]'),
    (("rules", Key("")), 'rules[""]'),
    (("rules", Key("-x")), 'rules["-x"]'),
    (("rules", Key("é")), 'rules["\\u00e9"]'),
    (("segments", "weird.key"), 'segments."weird.key"'),
    (("segments", "weird.key", "x"), 'segments."weird.key".x'),
    (("a b",), '"a b"'),
    (("0abc",), '"0abc"'),
    (("",), '""'),
    (("", ""), '"".""'),
    (("a[1]",), '"a[1]"'),
    ((Key("A"),), "[A]"),
    ((Key("A"), "x"), "[A].x"),
    ((Key("A"), Key("B"), 3), "[A][B][#3]"),
    (("items", 0, "port"), "items[#0].port"),
    (("items", 12), "items[#12]"),
    (("rules", Key(True)), "rules[true]"),
    (("rules", Key(False)), "rules[false]"),
    (("rules", Key("true")), 'rules["true"]'),
    (("rules", Key("null")), "rules[null]"),
    (("rules", Key(1.5)), "rules[1.5]"),
    (("rules", Key(1.0)), "rules[1.0]"),
    (("rules", Key(-0.25)), "rules[-0.25]"),
    (("rules", Key(1e20)), "rules[1e+20]"),
    (("rules", Key(1e-07)), "rules[1e-07]"),
    (("rules", Key("1e-07")), 'rules["1e-07"]'),
    (("rules", Key("1.5")), 'rules["1.5"]'),
    (
        ("routes", Key(("10.0.0.0", 24, "192.168.1.1", "GE3")), "cost"),
        'routes["10.0.0.0",24,"192.168.1.1",GE3].cost',
    ),
    (("links", Key(("u1", "IPv4"))), "links[u1,IPv4]"),
    (("links", Key(("a,b", "]", ""))), 'links["a,b","]",""]'),
    (("links", Key((True, 1.5, "true"))), 'links[true,1.5,"true"]'),
]


@pytest.mark.parametrize(("parts", "text"), EXAMPLES)
def test_rendering(parts: tuple[PathPart, ...], text: str) -> None:
    path = Path(parts)
    assert path == text
    assert str(path) == text
    assert path.parts == parts


@pytest.mark.parametrize(("parts", "text"), EXAMPLES)
def test_parse_is_the_inverse_of_rendering(
    parts: tuple[PathPart, ...], text: str
) -> None:
    assert Path.parse(text).parts == parts
    assert Path.parse(str(Path(parts))).parts == parts


def _random_parts(rng: random.Random) -> tuple[PathPart, ...]:
    alphabet = [
        "a",
        "Z",
        "_",
        "0",
        "9",
        "-",
        " ",
        ".",
        "[",
        "]",
        '"',
        ",",
        "\\",
        "#",
        "é",
        "\n",
        "e",
        "+",
    ]
    scalars: list[str | int | float | bool] = [
        0,
        1,
        7,
        -3,
        10**30,
        1.5,
        -2.25,
        3.0,
        1e20,
        1e-07,
        True,
        False,
    ]

    def text() -> str:
        return "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 6)))

    def key_part() -> str | int | float | bool:
        return text() if rng.randrange(2) else rng.choice(scalars)

    parts: list[PathPart] = []
    for _ in range(rng.randint(0, 6)):
        match rng.randrange(5):
            case 0:
                parts.append(text())
            case 1:
                parts.append(Key(text()))
            case 2:
                parts.append(Key(rng.choice(scalars)))
            case 3:
                parts.append(Key(tuple(key_part() for _ in range(rng.randint(2, 4)))))
            case _:
                parts.append(rng.randrange(0, 50))
    return tuple(parts)


@pytest.mark.parametrize("seed", range(5))
def test_random_paths_round_trip(seed: int) -> None:
    rng = random.Random(seed)
    for _ in range(300):
        parts = _random_parts(rng)
        path = Path(parts)
        assert Path.parse(str(path)).parts == parts, str(path)


def test_distinct_parts_render_distinctly() -> None:
    rng = random.Random(99)
    seen: dict[str, tuple[PathPart, ...]] = {}
    for _ in range(2000):
        parts = _random_parts(rng)
        text = str(Path(parts))
        assert seen.setdefault(text, parts) == parts, text


@pytest.mark.parametrize(
    "text",
    [
        "a.",
        ".a",
        "a..b",
        "a b",
        "a[1",
        "a[]",
        "a[#]",
        "a[#x]",
        "a[#-1]",
        'a["x"',
        'a["x"]]',
        'a["x]',
        '"unterminated',
        '"bad\\q"',
        "a[1]b",
        "a[1]]",
        "a.[1]",
        "1abc",
        "-a",
        "a[x y]",
        "a[ 1]",
        "a[007]",
        "a[+1]",
        "a[1.]",
        'a."x"y',
        "[",
        "]",
        "a[x,]",
        "a[,x]",
        "a[x,,y]",
        'a["x"y]',
        'a["x",]',
        "a[#1,x]",
        "a[x,#1]",
    ],
)
def test_parse_rejects_malformed_text(text: str) -> None:
    with pytest.raises(ValueError, match=r"^malformed path "):
        _ = Path.parse(text)


def test_composite_key_renders_and_parses_back() -> None:
    path = Path(("routes", Key(("10.0.0.0", 24, "192.168.1.1", "GE3")), "cost"))
    assert path == 'routes["10.0.0.0",24,"192.168.1.1",GE3].cost'
    assert Path.parse(str(path)).parts == path.parts


def test_key_text_of_a_composite_key() -> None:
    assert (
        key_text(("10.0.0.0", 24, "192.168.1.1", "GE3"))
        == '"10.0.0.0",24,"192.168.1.1",GE3'
    )
    assert key_text("Global Segment") == '"Global Segment"'
    assert key_text("a") == "a"


def test_a_path_is_its_text_for_comparison_and_hashing() -> None:
    path = Path(("segments", Key("A"), "name"))
    assert path == "segments[A].name"
    assert hash(path) == hash("segments[A].name")
    lookup: dict[str, int] = {path: 1}
    assert lookup["segments[A].name"] == 1
    assert isinstance(path, str)


def test_child_appends_one_part() -> None:
    root = Path(())
    path = root.child("segments").child(Key("Global Segment")).child("rules").child(0)
    assert path == 'segments["Global Segment"].rules[#0]'
    assert path.parts == ("segments", Key("Global Segment"), "rules", 0)
    assert root.parts == ()


def test_a_str_is_not_a_sequence_of_parts() -> None:
    with pytest.raises(TypeError):
        _ = Path("segments")


def test_copy_and_pickle_keep_the_structure() -> None:
    path = Path(("segments", Key("Corp.Guest v2"), 3))
    for clone in (
        copy.copy(path),
        copy.deepcopy(path),
        pickle.loads(pickle.dumps(path)),
    ):
        assert isinstance(clone, Path)
        assert clone == path
        assert clone.parts == path.parts
