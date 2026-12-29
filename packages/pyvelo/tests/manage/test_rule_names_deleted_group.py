from pathlib import Path
from typing import Final, NamedTuple

import pytest
from draft_helpers import delete_group, module, stored_object
from execute_helpers import writes
from fake_vco import FakeVco
from fake_vco_seed import Row
from pyvelo.manage.__main__ import main
from pyvelo.manage.draft import DraftError, edit
from pyvelo.manage.load import document_files
from schedule_edits import SPOKE_FILE
from schedule_helpers import GROUP, copy_hub_and_spokes, drop
from schedule_helpers import edit as edit_file

RULE: Final = """
      - name: block-x
        match:
          destination: {address_group: ut1-dc-servers}
        action: deny
"""


def delete_from_under_its_rule(fake: FakeVco, row: Row) -> str:
    logical_id = stored_object(fake, GROUP.name)["logicalId"]
    row["refs"] = {}
    delete_group(fake, GROUP.name)
    return f"no address group has logicalId {logical_id!r}"


class RuleWithoutGroup(NamedTuple):
    fake: FakeVco
    folder: Path
    common: list[str]
    why: str


@pytest.fixture
def applied(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> RuleWithoutGroup:
    fake, folder = FakeVco(), copy_hub_and_spokes(tmp_path)
    common = [str(folder), "--state", str(tmp_path / "state")]
    assert main(["apply", *common, "--commit", "c1"], client=fake.client()) == 0
    why = delete_from_under_its_rule(fake, module(fake, "ut1-spoke", "firewall"))
    _ = capsys.readouterr()
    return RuleWithoutGroup(fake, folder, common, why)


def drop_group_and_rule(folder: Path) -> None:
    edit_file(folder, SPOKE_FILE, RULE, " []\n")
    drop(folder, document_files(GROUP).plain)
    with (folder / "target.yaml").open("a") as target:
        _ = target.write(f"retire:\n  address_groups: [{GROUP.name}]\n")


def unread_line(why: str) -> str:
    return (
        f'{SPOKE_FILE} segments["Global Segment"].firewall (firewall):'
        f" cannot be read: firewall rule 'block-x': {why}\n"
    )


def test_drift_names_the_rule_when_the_files_have_neither_it_nor_its_group(
    applied: RuleWithoutGroup, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, common, why = applied
    drop_group_and_rule(folder)
    sent = writes(fake)
    assert main(["drift", *common], client=fake.client()) == 4
    assert capsys.readouterr().out == unread_line(why)
    assert writes(fake) == sent


def test_a_refused_drift_names_the_rule_whose_group_is_gone_too(
    applied: RuleWithoutGroup, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, _, common, why = applied
    assert main(["drift", *common], client=fake.client()) == 3
    told = capsys.readouterr().out
    assert GROUP.label in told.splitlines()[0]
    assert told.endswith("\n" + unread_line(why))


def test_an_apply_names_the_rule_whose_group_is_gone_and_does_not_remove_it(
    applied: RuleWithoutGroup, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, folder, common, why = applied
    drop_group_and_rule(folder)
    sent = writes(fake)
    assert main(["apply", *common, "--commit", "c2"], client=fake.client()) == 5
    told = capsys.readouterr().out
    at = 'Profile ut1-spoke segments["Global Segment"].firewall'
    assert f"? {at}.block-x: firewall rule 'block-x': {why}\n" in told
    assert "stuck: the files change" in told
    assert writes(fake) == sent


@pytest.mark.parametrize(
    ("rules", "which", "key"),
    [("firewall", "firewall", "outbound"), ("business_policy", "QOS", "rules")],
)
async def test_a_draft_names_the_rule_whose_group_is_gone_and_does_not_remove_it(
    fake: FakeVco, rules: str, which: str, key: str
) -> None:
    row = module(fake, "ut1-spoke", which)
    rule = row["data"]["segments"][0][key][0]
    rule["match"]["dAddressGroup"] = stored_object(fake, GROUP.name)["logicalId"]
    why = delete_from_under_its_rule(fake, row)
    async with edit(fake.client()) as draft:
        spoke = await draft.profile("ut1-spoke")
        held = {"firewall": spoke.firewall, "business_policy": spoke.business_policy}
        with pytest.raises(DraftError) as refused:
            held[rules].remove(rule["name"])
    noun = rules.replace("_", " ")
    assert str(refused.value) == (
        f"profile ut1-spoke: {rules} cannot be read, so it cannot be edited:"
        f" {noun} rule {rule['name']!r}: {why}"
    )
