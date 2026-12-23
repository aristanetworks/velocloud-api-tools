import random
from itertools import pairwise

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pyvelo.manage.draft.listed import entry_lines, move_lines, moved

RULES = [f"rule-{n:03}" for n in range(1, 301)]


def with_moved(first: int, to: int, count: int = 1) -> list[str]:
    rest = [*RULES]
    block = rest[first - 1 : first - 1 + count]
    del rest[first - 1 : first - 1 + count]
    return [*rest[: to - 1], *block, *rest[to - 1 :]]


@pytest.mark.parametrize(
    ("after", "line"),
    [
        (
            with_moved(250, 12),
            '> firewall["rule-250"] moved from 250 to 12, now after "rule-011"',
        ),
        (
            with_moved(12, 250),
            '> firewall["rule-012"] moved from 12 to 250, now after "rule-250"',
        ),
        (
            with_moved(50, 51),
            '> firewall["rule-051"] moved from 51 to 50, now after "rule-049"',
        ),
        (with_moved(300, 1), '> firewall["rule-300"] moved from 300 to 1, now first'),
        (
            ["new", *(r for r in with_moved(250, 12) if r != "rule-100")],
            '> firewall["rule-250"] moved from 250 to 13, now after "rule-011"',
        ),
    ],
)
def test_one_move_among_300_rules_is_one_line(after: list[str], line: str) -> None:
    assert move_lines("firewall", RULES, after) == [line]


def test_a_block_that_moves_together_is_one_line() -> None:
    (line,) = move_lines("firewall", RULES, with_moved(101, 1, 20))
    assert line.startswith('> firewall: 20 rules, "rule-101" to "rule-120", moved from')
    assert line.endswith(" 101-120 to 1-20, now first")


def test_separate_moves_are_a_line_each() -> None:
    after = [*RULES]
    for first, to in ((200, 5), (40, 290), (120, 60)):
        after.insert(to - 1, after.pop(first - 1))
    assert len(move_lines("firewall", RULES, after)) == 3


def test_added_and_removed_rules_move_nothing() -> None:
    assert (
        move_lines("firewall", RULES, ["new", *RULES[1:200], "x", *RULES[200:]]) == []
    )


@pytest.mark.parametrize("seed", [None, 1])
def test_many_moves_are_one_line(seed: int | None) -> None:
    after = RULES[::-1]
    if seed is not None:
        random.Random(seed).shuffle(after)
    (line,) = move_lines("firewall", RULES, after)
    assert "of 300 rules change place, too many to list" in line
    assert len(line) < 120


@given(before=st.lists(st.integers(), unique=True, max_size=30), data=st.data())
def test_the_rules_not_moved_keep_their_order(
    before: list[int], data: st.DataObject
) -> None:
    names = [str(n) for n in before]
    after = data.draw(st.permutations(names))
    gone = set(moved(names, after))
    stay = [name for name in names if name not in gone]
    assert [name for name in after if name not in gone] == stay
    ascents = [a for a, b in pairwise(after) if names.index(a) < names.index(b)]
    assert bool(gone) == (len(ascents) < len(after) - 1)


def test_a_change_to_a_long_filter_lists_only_the_entries_that_differ() -> None:
    before = [f"10.0.{n}.0/24" for n in range(200)]
    after = [*before[:5], "10.9.0.0/16", *before[6:]]
    assert entry_lines("corp", before, after, str) == [
        "- corp entry 6: 10.0.5.0/24",
        "+ corp entry 6: 10.9.0.0/16",
    ]
    (line,) = entry_lines("corp", before, before[::-1], str)
    assert "too many to list" in line


def test_a_moved_rule_whose_number_stays_the_same_shows_no_numbers() -> None:
    assert move_lines("firewall", ["a", "b", "c"], ["new", "b", "a", "c"]) == [
        '> firewall["b"] moved, now after "new"'
    ]
