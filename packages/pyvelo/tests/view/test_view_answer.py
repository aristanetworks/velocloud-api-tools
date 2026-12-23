import pytest
from pyvelo.view.answer import Item, Unseen, compose, shown_name
from view_helpers import LONGEST


def items(count: int, width: int = 60) -> list[Item]:
    return [Item(f"[{n // 40}]", f"{n:04} ".ljust(width, "x")) for n in range(count)]


def test_a_short_answer_is_whole() -> None:
    answer = compose(["head"], [Item("[A]", "1"), Item("[A]", "2"), Item("[B]", "3")])
    assert answer.text == "head\n[A]\n1\n2\n[B]\n3"
    assert not answer.truncated


def test_a_long_answer_is_cut_between_lines_and_names_the_next_call() -> None:
    answer = compose(["head"], items(212), noun="rules", call="section=firewall")
    assert answer.truncated
    assert len(answer.text) <= LONGEST
    lines = answer.text.splitlines()
    shown = sum(line.endswith("x") for line in lines)
    assert lines[-1] == f"{shown} of 212 rules. Next: section=firewall offset={shown}"


def test_the_next_call_continues_where_the_last_stopped_under_its_heading() -> None:
    first = compose(["head"], items(212), noun="rules", call="section=firewall")
    offset = int(first.text.rpartition("=")[2])
    second = compose(
        ["head"], items(212), noun="rules", call="section=firewall", offset=offset
    )
    lines = second.text.splitlines()
    assert lines[1] == f"[{offset // 40}]"
    assert lines[2].startswith(f"{offset:04}")


def test_a_cut_answer_keeps_what_was_not_seen_and_the_head() -> None:
    unseen = (
        Unseen("firewall rule 3", "dscp is 46", "held"),
        Unseen("edge a", "timed out", "failed"),
        Unseen("NAT", "", "not_covered"),
        Unseen("DNS", "", "not_covered"),
    )
    answer = compose(["edge a", "firewall OFF"], items(500), unseen=unseen)
    assert answer.truncated
    assert len(answer.text) <= LONGEST
    assert answer.unseen == unseen
    for line in (
        "firewall OFF",
        "cannot be shown: firewall rule 3: dscp is 46",
        "read failed: edge a: timed out",
        "not covered: NAT, DNS",
    ):
        assert line in answer.text.splitlines()


def test_many_failures_of_one_reason_are_one_line_with_their_count() -> None:
    unseen = [Unseen(f"edge {n}", "timed out", "failed") for n in range(300)]
    answer = compose(["head"], items(500), unseen=unseen)
    assert len(answer.text) <= LONGEST
    assert "and 292 more: timed out" in answer.text
    assert len(answer.unseen) == 300


def test_many_failures_of_different_reasons_still_fit_and_are_counted() -> None:
    unseen = [Unseen(f"edge {n}", f"{n} " + "y" * 900, "held") for n in range(300)]
    answer = compose(["head"], items(500), unseen=unseen)
    assert len(answer.text) <= LONGEST
    assert "more reasons not shown" in answer.text


def test_an_offset_past_the_end_says_so() -> None:
    answer = compose(["head"], items(3), offset=9, noun="rules")
    assert answer.text == "head\noffset 9 is past the last of 3 rules"


def test_an_offset_below_zero_is_refused() -> None:
    with pytest.raises(ValueError, match="offset"):
        compose(["head"], items(3), offset=-1)


def test_one_line_too_long_is_cut_and_says_so() -> None:
    answer = compose(["head"], [Item("", "z" * 9000), Item("", "last")])
    assert len(answer.text) <= LONGEST
    assert "(line cut: " in answer.text
    assert answer.text.endswith("last")


@pytest.mark.parametrize(
    ("name", "shown"),
    [
        ("ut1-spoke", "ut1-spoke"),
        ("Global Segment", "Global Segment"),
        ("Email bulk/DATA", "Email bulk/DATA"),
        (" x", '" x"'),
        ("a  b", '"a  b"'),
        ("A & B: ok -> allow", '"A & B: ok -> allow"'),
        ("a\nb", '"a\\nb"'),
        ("a\u2028b", '"a\\u2028b"'),
        ("", '""'),
    ],
)
def test_a_name_is_one_line_and_quoted_when_unusual(name: str, shown: str) -> None:
    assert shown_name(name) == shown
