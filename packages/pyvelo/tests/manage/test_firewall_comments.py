import copy
import dataclasses
import re
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from api_tokens import AUTHOR, ENTERPRISE_OWNER_READS, REFUSED_SCOPE_READS
from execute_helpers import ids_of, run, u1_applied, writes
from fake_vco import UPDATE, FakeVco, held
from lab_stages import profile_at
from put_context import desired_at
from pyvelo.core.json import Json
from pyvelo.manage import run as run_module
from pyvelo.manage.adopt import Adopted, adopt
from pyvelo.manage.bindings.base import Unrepresentable
from pyvelo.manage.bindings.desired import CommentStamp, PutError
from pyvelo.manage.bindings.firewall_get import read_rule
from pyvelo.manage.bindings.helpers import as_object, rows_at
from pyvelo.manage.bindings.puts import FIREWALL_PUT
from pyvelo.manage.compare import FieldOutcome
from pyvelo.manage.flatten import render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import (
    COMMENTS_ONLY_ADDED,
    FirewallMatch,
    FirewallRule,
)
from pyvelo.manage.run import roll_back
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import EVERYTHING, Named, SelectionRefused
from pyvelo.manage.snapshot import ProfileWire
from pyvelo.manage.state_files import opened_store
from rule_match_cases import DUAL, NAMES, row
from schedule_documents import with_spoke_rules
from schedule_helpers import SPOKE, copy_hub_and_spokes, edit, load
from state_helpers import stored

STAGE: Final = "20-spoke1-css-automation"
STAMP: Final = CommentStamp.at(datetime(2026, 12, 19, 8, 30, 1, 250000, UTC), AUTHOR)
UI_ENTRY: Final[dict[str, Json]] = {
    "message": "a",
    "date": "2026-12-01T10:00:00.000Z",
    "author": "ui-user@example.invalid",
}
UI_B: Final[dict[str, Json]] = {**UI_ENTRY, "message": "b"}
RULE: Final = ("segments", GLOBAL_SEGMENT, "firewall", "block-x")
SPOKE_FILE: Final = PurePosixPath("profiles/ut1-spoke.yaml")
DATE: Final = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


def block_x(*comments: str, action: str = "deny") -> FirewallRule:
    return FirewallRule.model_validate(
        {
            "name": "block-x",
            "match": {"destination": {"address_group": "ut1-dc-servers"}},
            "action": action,
            **({"comments": comments} if comments else {}),
        }
    )


def block_x_row(module: Json) -> dict[str, Json]:
    segment = rows_at(as_object(module).get("data"), "segments")[0]
    return next(r for r in rows_at(segment, "outbound") if r.get("name") == "block-x")


def stored_rule(wire: ProfileWire) -> dict[str, Json]:
    return block_x_row(wire.modules["firewall"])


def spoke_with(**stored: Json) -> ProfileWire:
    wire = copy.deepcopy(profile_at(STAGE)[0])
    found = stored_rule(wire)
    _ = found.pop("comments", None)
    found.update(stored)
    return wire


def put(wire: ProfileWire, rule: FirewallRule, *, stamp: bool = True) -> ProfileWire:
    ctx = desired_at(STAGE)
    ctx = dataclasses.replace(ctx, comment_stamp=STAMP if stamp else None)
    return FIREWALL_PUT.put(wire, {GLOBAL_SEGMENT: (rule,)}, ctx)


@pytest.mark.parametrize("stored", [{"comments": None}, {"comments": []}, {}])
def test_a_rule_without_stored_comments_reads_with_comments_left_out(
    stored: dict[str, Json],
) -> None:
    rule = {k: v for k, v in row(DUAL).items() if k != "comments"} | stored
    found = read_rule(rule, NAMES)
    assert isinstance(found, FirewallRule)
    assert found.comments is None


def test_each_stored_comment_reads_as_its_message_oldest_first() -> None:
    entries: list[Json] = [UI_ENTRY, UI_B]
    assert read_rule(row(DUAL, comments=entries), NAMES) == FirewallRule(
        name="r", match=FirewallMatch(), action="deny", comments=("a", "b")
    )


@pytest.mark.parametrize(
    "entry", [{"date": "d", "author": "x"}, {**UI_ENTRY, "message": 5}, "a"]
)
def test_a_stored_comment_without_a_text_message_holds_the_rule(entry: Json) -> None:
    found = read_rule(row(DUAL, comments=[UI_ENTRY, entry]), NAMES)
    assert isinstance(found, Unrepresentable)
    assert "a stored comment has no text message" in found.reason


@pytest.mark.parametrize("comments", [[], [""]])
def test_an_empty_comment_list_or_message_is_refused(comments: list[str]) -> None:
    with pytest.raises(ValueError, match="comments"):
        _ = FirewallRule.model_validate(
            {**block_x().model_dump(), "comments": comments}
        )


@pytest.mark.parametrize("stored", [{"comments": None}, {"comments": []}, {}])
def test_comments_left_out_keep_the_stored_value_as_read(
    stored: dict[str, Json],
) -> None:
    written = stored_rule(put(spoke_with(**stored), block_x(action="allow")))
    assert written["action"] == {"allow_or_deny": "allow"}
    assert {k: v for k, v in written.items() if k == "comments"} == stored


def test_stated_comments_keep_the_stored_entries_and_append_the_rest() -> None:
    stored: dict[str, Json] = {**UI_ENTRY, "date": "2026-12-01T10:00:00Z", "x": None}
    written = stored_rule(put(spoke_with(comments=[stored]), block_x("a", "b", "c")))
    assert written["comments"] == [
        stored,
        {"message": "b", "date": "2026-12-19T08:30:01.250Z", "author": AUTHOR},
        {"message": "c", "date": "2026-12-19T08:30:01.250Z", "author": AUTHOR},
    ]


def test_stated_comments_the_vco_holds_leave_the_rule_as_stored() -> None:
    wire = spoke_with(comments=[UI_ENTRY])
    assert stored_rule(put(wire, block_x("a"), stamp=False)) == stored_rule(wire)


@pytest.mark.parametrize("stated", [("b",), ("b", "a"), ("x", "a")])
def test_a_put_that_drops_rewords_or_reorders_a_comment_is_refused(
    stated: tuple[str, ...],
) -> None:
    wire = spoke_with(comments=[UI_ENTRY, UI_B])
    with pytest.raises(
        PutError, match=f"firewall rule 'block-x': {COMMENTS_ONLY_ADDED}"
    ):
        _ = put(wire, block_x(*stated))


def spoke_rules(*comments: str) -> Documents:
    return with_spoke_rules(firewall=(block_x(*comments),))


def vco_rule(fake: FakeVco, root: Path) -> dict[str, Json]:
    return block_x_row(held(fake, ids_of(root)[SPOKE], "firewall"))


def spoke_entries(fake: FakeVco, root: Path) -> list[dict[str, Json]]:
    return rows_at(vco_rule(fake, root), "comments")


def messages(entries: list[dict[str, Json]]) -> list[Json]:
    return [entry.get("message") for entry in entries]


def set_vco_comments(fake: FakeVco, root: Path, entries: list[Json]) -> None:
    vco_rule(fake, root)["comments"] = entries


def owner_reads(fake: FakeVco) -> int:
    return sum(
        fake.count(method) for method in (*REFUSED_SCOPE_READS, *ENTERPRISE_OWNER_READS)
    )


async def test_apply_appends_comments_with_the_run_time_and_token_owner(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    sent = len(writes(fake))
    report = await run(fake, spoke_rules("a", "b"), root)
    assert report.ok, report
    assert writes(fake)[sent:] == [UPDATE]
    entries = spoke_entries(fake, root)
    assert messages(entries) == ["a", "b"]
    assert [e.get("author") for e in entries] == [AUTHOR, AUTHOR]
    first, second = (e.get("date") for e in entries)
    assert isinstance(first, str)
    assert DATE.fullmatch(first)
    assert second == first


async def test_the_owner_is_looked_up_once_per_client_and_only_to_add(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    assert owner_reads(fake) == 0
    client = fake.client()
    with opened_store(root, "lab") as store:
        for comments in (("a",), ("a", "b"), ("a", "b")):
            report = await run_module.apply(
                spoke_rules(*comments), client, store, commit="t", version=lambda: "v"
            )
            assert report.ok, report
    assert [fake.count(m) for m in (*REFUSED_SCOPE_READS, *ENTERPRISE_OWNER_READS)] == [
        1,
        1,
        1,
        1,
    ]
    assert messages(spoke_entries(fake, root)) == ["a", "b"]


async def test_comments_left_out_keep_the_vcos_and_show_no_drift(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, spoke_rules(), root)).ok
    set_vco_comments(fake, root, [UI_ENTRY])
    sent = len(writes(fake))
    report = await run(fake, spoke_rules(), root)
    assert report.ok, report
    assert report.plan is not None
    assert [c.path for r in report.plan.resources for c in r.changes] == []
    assert len(writes(fake)) == sent
    assert spoke_entries(fake, root) == [UI_ENTRY]
    assert owner_reads(fake) == 0


async def test_a_rule_that_leaves_comments_out_is_changed_keeping_the_vcos(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, spoke_rules(), root)).ok
    set_vco_comments(fake, root, [UI_ENTRY])
    allowed = with_spoke_rules(firewall=(block_x(action="allow"),))
    sent = len(writes(fake))
    report = await run(fake, allowed, root)
    assert report.ok, report
    assert writes(fake)[sent:] == [UPDATE]
    assert vco_rule(fake, root)["action"] == {"allow_or_deny": "allow"}
    assert spoke_entries(fake, root) == [UI_ENTRY]
    assert owner_reads(fake) == 0


async def test_stated_comments_the_vco_does_not_start_with_are_refused(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, spoke_rules("a", "b"), root)).ok
    sent = len(writes(fake))
    for stated in (("b", "a"), ("a",), ("a", "x")):
        report = await run(fake, spoke_rules(*stated), root)
        assert report.refused is not None
        assert (
            f"Profile ut1-spoke {render_path(RULE)}: {COMMENTS_ONLY_ADDED}"
            in report.refused
        )
    assert len(writes(fake)) == sent


async def test_a_comment_missing_at_the_end_is_appended_again(tmp_path: Path) -> None:
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, spoke_rules("a", "b"), root)).ok
    first, _ = spoke_entries(fake, root)
    set_vco_comments(fake, root, [first])
    report = await run(fake, spoke_rules("a", "b"), root)
    assert report.ok, report
    entries = spoke_entries(fake, root)
    assert entries[0] == first
    assert messages(entries) == ["a", "b"]


async def drifted(tmp_path: Path) -> tuple[FakeVco, Path, RunReport]:
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, spoke_rules("a"), root)).ok
    set_vco_comments(fake, root, [*spoke_entries(fake, root), UI_B])
    sent = len(writes(fake))
    report = await run(fake, spoke_rules("a"), root)
    assert len(writes(fake)) == sent
    return fake, root, report


async def test_a_comment_added_in_the_vco_is_drift_on_the_rule(tmp_path: Path) -> None:
    _, _, report = await drifted(tmp_path)
    assert report.plan is not None
    (comparison,) = report.plan.resources
    assert [(c.path, c.outcome) for c in comparison.changes] == [
        (RULE, FieldOutcome.DRIFT)
    ]


async def test_rolling_back_a_comment_added_in_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, root, _ = await drifted(tmp_path)
    sent = len(writes(fake))
    for selection in ((Named(SPOKE, RULE),), EVERYTHING):
        with (
            opened_store(root, "lab") as store,
            pytest.raises(SelectionRefused) as refused,
        ):
            _ = await roll_back(
                spoke_rules("a"), fake.client(), store, selection, commit="back"
            )
        rule = f"Profile ut1-spoke {render_path(RULE)}"
        assert refused.value.problems == (
            f"{rule}: {COMMENTS_ONLY_ADDED}; nothing to rollback",
        )
    assert len(writes(fake)) == sent


async def test_adopting_a_comment_added_in_the_vco_writes_every_message(
    tmp_path: Path,
) -> None:
    folder = copy_hub_and_spokes(tmp_path)
    edit(
        folder,
        SPOKE_FILE,
        "        action: deny\n",
        "        action: deny\n        comments: [a]\n",
    )
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, load(folder), root)).ok
    set_vco_comments(fake, root, [*spoke_entries(fake, root), UI_B])
    result = await adopt(
        load(folder),
        fake.client(),
        stored(root),
        (Named(SPOKE, RULE),),
        directory=folder,
    )
    assert isinstance(result, Adopted)
    assert "comments: [a, b]" in (folder / SPOKE_FILE).read_text()


async def test_a_failed_owner_lookup_fails_the_run_before_any_write(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    fake.fail_next("enterprise/getApiTokens")
    sent = len(writes(fake))
    report = await run(fake, spoke_rules("a"), root)
    assert report.refused is not None
    assert "author of the comments" in report.refused
    assert len(writes(fake)) == sent
    assert (await run(fake, spoke_rules("a"), root)).ok
    assert messages(spoke_entries(fake, root)) == ["a"]


async def test_adopting_a_rule_that_leaves_comments_out_keeps_them_out(
    tmp_path: Path,
) -> None:
    folder = copy_hub_and_spokes(tmp_path)
    fake, root = await u1_applied(tmp_path)
    assert (await run(fake, load(folder), root)).ok
    set_vco_comments(fake, root, [UI_ENTRY])
    vco_rule(fake, root)["action"] = {"allow_or_deny": "allow"}
    result = await adopt(
        load(folder),
        fake.client(),
        stored(root),
        (Named(SPOKE, RULE),),
        directory=folder,
    )
    assert isinstance(result, Adopted)
    text = (folder / SPOKE_FILE).read_text()
    assert "comments" not in text
    assert "        action: allow\n" in text
    report = await run(fake, load(folder), root)
    assert report.ok, report
    assert spoke_entries(fake, root) == [UI_ENTRY]
