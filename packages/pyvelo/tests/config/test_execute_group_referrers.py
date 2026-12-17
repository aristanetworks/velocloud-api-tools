import copy
from pathlib import Path
from typing import Any, Final

from change_sets import CHANGES
from execute_helpers import converged, run, store_text
from fake_vco import UPDATE, FakeVco, rpc
from fake_vco_behaviours import GROUP_REF
from fake_vco_groups import DELETE_GROUP
from schedule_helpers import HUB_AND_SPOKES, load

GROUP: Final = "ut1-guest-blocked"
FOREIGN_PROFILE: Final = 900001
FOREIGN_MODULE: Final = 900002

type Row = dict[str, Any]


def only_rules_on(data: Row, group: str) -> Row:
    kept = copy.deepcopy(data)
    for segment in kept["segments"]:
        segment["outbound"] = [
            rule
            for rule in segment["outbound"]
            if (rule.get("match") or {}).get("dAddressGroup") == group
        ]
    return kept


def add_foreign_rule(fake: FakeVco) -> None:
    (group,) = (o for o in fake.store.objects.values() if o["name"] == GROUP)
    (spoke,) = (
        c for c in fake.store.configurations.values() if c["name"] == "ut1-spoke"
    )
    shape = copy.deepcopy(fake.store.module_row(spoke["id"], "firewall"))
    held = shape["refs"][GROUP_REF]
    shape.update(
        id=FOREIGN_MODULE,
        configurationId=FOREIGN_PROFILE,
        data=only_rules_on(shape["data"], group["logicalId"]),
        refs={
            GROUP_REF: [
                r
                for r in (held if isinstance(held, list) else [held])
                if r["logicalId"] == group["logicalId"]
            ]
        },
    )
    assert any(s["outbound"] for s in shape["data"]["segments"])
    fake.store.add_configuration(
        {"id": FOREIGN_PROFILE, "name": "foreign-profile", "modules": [shape]}
    )


def remove_foreign_rule(fake: FakeVco) -> None:
    row = fake.store.rows[FOREIGN_MODULE]
    data = copy.deepcopy(row["data"])
    for segment in data["segments"]:
        segment["outbound"] = []
    update = {"data": data, "refs": {}}
    params = {"id": FOREIGN_MODULE, "_update": update, "returnData": True}
    assert "result" in rpc(fake, UPDATE, params)


async def test_deleting_a_group_a_foreign_rule_uses_stops_with_the_reason(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, load(HUB_AND_SPOKES), tmp_path)).ok
    for name in (
        "u2-1-adds",
        "u2-2-bgp-delete",
        "u3-new-spoke",
        "u4-1-groups",
        "u4-2-group-rename",
    ):
        assert (await run(fake, load(CHANGES / name), tmp_path)).ok, name
    add_foreign_rule(fake)
    after = load(CHANGES / "u4-3-group-delete")

    stopped = await run(fake, after, tmp_path)

    assert stopped.executed is not None
    assert stopped.executed.stop is not None
    assert stopped.executed.stop.rendered == f"delete AddressGroup {GROUP}"
    assert stopped.executed.stop.reason == (
        f"the call failed: address group {GROUP} is still used by a rule"
        " outside these files; remove that rule first; nothing sent"
    )
    assert not stopped.ok
    spoke = store_text(tmp_path)["lab/resources/profiles/ut1-spoke.yaml"]
    assert "guest-blocked" not in spoke
    assert fake.count(DELETE_GROUP) == 1

    remove_foreign_rule(fake)
    resumed = await run(fake, after, tmp_path)
    assert resumed.ok
    assert fake.count(DELETE_GROUP) == 2
    assert GROUP not in {o["name"] for o in fake.store.objects.values()}
    assert await converged(fake, after, tmp_path)
