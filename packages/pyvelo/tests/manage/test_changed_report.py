import random
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from drift_helpers import lines
from execute_helpers import U1, configuration_named, record_in, run
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import FirewallRule
from pyvelo.manage.run_report import RunReport, render_report
from schedule_documents import (
    leaving,
    retiring,
    with_local_as,
    with_profile,
    without_guest,
)
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2

FIREWALL: Final = 'segments["Global Segment"].firewall'
DRIFTED: Final = f"profiles/ut1-spoke.yaml {FIREWALL} (firewall): "
RULES: Final = U1.profiles[SPOKE.name].segments[GLOBAL_SEGMENT].firewall
TOO_MANY: Final = "270 of 300 rules changed place, too many to list"
MANY: Final = tuple(
    RULES[0].model_copy(update={"name": f"rule-{n:03}"}) for n in range(1, 301)
)


def with_rules(rules: Sequence[FirewallRule], docs: Documents = U1) -> Documents:
    profile = docs.profiles[SPOKE.name]
    segment = profile.segments[GLOBAL_SEGMENT].model_copy(
        update={"firewall": tuple(rules)}
    )
    segments = {**profile.segments, GLOBAL_SEGMENT: segment}
    return with_profile(docs, profile.model_copy(update={"segments": segments}))


def allowing(rules: Sequence[FirewallRule]) -> tuple[FirewallRule, ...]:
    return (rules[0].model_copy(update={"action": "allow"}), *rules[1:])


def moved(rules: Sequence[FirewallRule], first: int, to: int) -> list[FirewallRule]:
    after = [*rules]
    after.insert(to - 1, after.pop(first - 1))
    return after


def shuffled(rules: Sequence[FirewallRule]) -> list[FirewallRule]:
    return random.Random(1).sample(rules, len(rules))


async def recorded(root: Path, docs: Documents = U1) -> FakeVco:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, U1, root)
    if docs is not U1:
        assert (await run(fake, docs, root)).ok
    return fake


def changed(report: RunReport) -> list[str]:
    text = render_report(report).splitlines()
    if "changed" not in text:
        return []
    block = text[text.index("changed") + 1 :]
    end = next((n for n, line in enumerate(block) if line[:2] != "  "), len(block))
    return [line[2:] for line in block[:end]]


def outside_order(fake: FakeVco, names: Sequence[str]) -> None:
    def reorder(row: Row) -> None:
        segment = row["data"]["segments"][0]
        rules = {rule["name"]: rule for rule in segment["outbound"]}
        spare = next(iter(rules.values()))
        segment["outbound"] = [
            rules.get(name)
            or {
                **spare,
                "name": name,
                "ruleLogicalId": "00000000-0000-4000-8000-000000000001",
            }
            for name in names
        ]

    row = fake.store.module_row(configuration_named(fake, SPOKE.name), "firewall")
    fake.store.other_writer(row["id"], reorder)


async def test_a_changed_setting_is_printed_with_both_values(tmp_path: Path) -> None:
    fake = await recorded(tmp_path)
    assert changed(await run(fake, with_local_as(U1, 65001), tmp_path)) == [
        "Edge ut1-hub-1",
        '  ~ segments["Global Segment"].bgp.local_as: 65000 -> 65001',
    ]


GUEST: Final = FirewallRule.model_validate(
    {"name": "block-guest", "match": {"source": "10.20.0.0/16"}, "action": "deny"}
)


@pytest.mark.parametrize(
    ("before", "after", "line"),
    [
        (RULES, allowing(RULES), f"~ {FIREWALL}.block-x.action: deny -> allow"),
        (
            RULES,
            (GUEST, *RULES),
            f"+ {FIREWALL}.block-guest, first: action deny, source 10.20.0.0/16",
        ),
        (RULES, RULES[::-1], f"> {FIREWALL}.AllowAny moved from 2 to 1, now first"),
        (
            MANY,
            moved(MANY, 250, 12),
            f'> {FIREWALL}.rule-250 moved from 250 to 12, now after "rule-011"',
        ),
        (
            MANY,
            shuffled(MANY),
            f"~ {FIREWALL}: {TOO_MANY}; the file has the new order",
        ),
    ],
    ids=["field", "added", "swapped", "moved", "shuffled"],
)
async def test_a_change_of_the_rules_is_one_line(
    before: Sequence[FirewallRule],
    after: Sequence[FirewallRule],
    line: str,
    tmp_path: Path,
) -> None:
    docs = U1 if before is RULES else with_rules(before)
    fake = await recorded(tmp_path, docs)
    report = await run(fake, with_rules(after), tmp_path)
    assert report.ok
    assert changed(report) == ["Profile ut1-spoke", f"  {line}"]


BOTH: Final = with_local_as(with_rules(allowing(RULES)), 65001)
FIRST_ONLY: Final = [
    "Edge ut1-hub-1",
    '  ~ segments["Global Segment"].bgp.local_as: 65000 -> 65001',
]


@pytest.mark.parametrize(
    ("fault", "nth", "expected"),
    [
        ("fail", 1, []),
        ("fail", 2, FIRST_ONLY),
        ("lose", 1, []),
        ("lose", 2, FIRST_ONLY),
    ],
)
async def test_a_stopped_run_prints_only_what_was_read_back(
    fault: str, nth: int, expected: list[str], tmp_path: Path
) -> None:
    fake = await recorded(tmp_path)
    fake.calls.clear()
    (fake.fail_next if fault == "fail" else fake.lose_next)(UPDATE, nth=nth)
    report = await run(fake, BOTH, tmp_path)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert report.executed.stop.step == nth
    assert changed(report) == expected
    assert f"stopped at step {nth} " in render_report(report)


async def test_a_run_limited_before_its_first_step_prints_no_change(
    tmp_path: Path,
) -> None:
    fake = await recorded(tmp_path)
    assert changed(await run(fake, BOTH, tmp_path, limit=0)) == []


async def test_a_write_the_vco_did_not_keep_is_not_printed(tmp_path: Path) -> None:
    fake = await recorded(tmp_path)
    fake.leave_unchanged(UPDATE)
    report = await run(fake, with_local_as(U1, 65001), tmp_path)
    assert not report.ok
    assert changed(report) == []


async def test_a_removal_on_edges_by_a_write_that_failed_its_check_is_not_printed(
    tmp_path: Path,
) -> None:
    fake = await recorded(tmp_path)
    settings = configuration_named(fake, SPOKE.name)

    def drop_a_vlan(row: Row) -> None:
        for model in row["data"]["models"].values():
            for port in model["lan"]["interfaces"]:
                port["vlanIds"] = (port.get("vlanIds") or [])[:1]

    fake.after[UPDATE] = lambda _params, _result: fake.store.other_writer(
        fake.store.module_row(settings, "deviceSettings")["id"], drop_a_vlan
    )
    report = await run(fake, without_guest(U1), tmp_path)
    assert "reads differently after the write" in render_report(report)
    assert changed(report) == []


async def test_a_new_and_a_deleted_object_are_one_line_each(tmp_path: Path) -> None:
    fake, root = FakeVco(), tmp_path / "state"
    first = await run(fake, replace(U1, edges={}, profiles={}), root)
    assert changed(first) == ["AddressGroup ut1-dc-servers", "  + created"]
    fake = await recorded(tmp_path)
    report = await run(fake, retiring(U1, SPOKE_2), tmp_path)
    assert report.ok
    assert changed(report) == ["Edge ut1-spoke-2", "  - deleted"]


async def test_a_setting_removed_by_another_objects_write_is_printed(
    tmp_path: Path,
) -> None:
    fake = await recorded(tmp_path)
    report = await run(fake, without_guest(U1), tmp_path)
    assert report.ok
    found = changed(report)
    assert found.index("Profile ut1-spoke") < found.index(f"Edge {SPOKE_1.name}")
    assert any(
        "vlans.guest" in line for line in found[found.index("Edge ut1-spoke-1") :]
    )


@pytest.mark.parametrize(
    ("order", "line"),
    [
        (
            [rule.name for rule in moved(MANY, 250, 12)],
            'rule-250 moved from 250 to 12, now after "rule-011"',
        ),
        (
            [rule.name for rule in shuffled(MANY)],
            TOO_MANY,
        ),
    ],
)
async def test_drift_of_the_order_prints_what_moved(
    order: list[str], line: str, tmp_path: Path
) -> None:
    fake = await recorded(tmp_path, with_rules(MANY))
    outside_order(fake, order)
    assert await lines(fake, with_rules(MANY), tmp_path) == [
        f"{DRIFTED}in the VCO, {line}"
    ]


async def test_drift_prints_the_place_of_a_rule_added_or_removed(
    tmp_path: Path,
) -> None:
    fake = await recorded(tmp_path)
    outside_order(fake, ["block-guest", "AllowAny"])
    found = await lines(fake, U1, tmp_path)
    assert [line for line in found if line.startswith(DRIFTED)] == [
        f"{DRIFTED}in the VCO, block-guest is new, first",
        f"{DRIFTED}in the VCO, block-x is gone",
    ]


async def test_an_order_changed_on_both_sides_prints_each(tmp_path: Path) -> None:
    few = MANY[:4]
    fake = await recorded(tmp_path, with_rules(few))
    outside_order(fake, [rule.name for rule in moved(few, 4, 1)])
    found = await lines(fake, with_rules(moved(few, 1, 4)), tmp_path)
    assert found == [
        f'{DRIFTED}in the files, rule-001 moved from 1 to 4, now after "rule-004"',
        f"{DRIFTED}in the VCO, rule-004 moved from 4 to 1, now first",
    ]


async def test_a_forgotten_object_is_not_shown_as_deleted(tmp_path: Path) -> None:
    fake = await recorded(tmp_path)
    report = await run(fake, leaving(U1, SPOKE_2), tmp_path)
    assert report.ok
    assert changed(report) == []
    assert "Edge ut1-spoke-2: no longer managed; nothing was sent for it\n" in (
        render_report(report)
    )
