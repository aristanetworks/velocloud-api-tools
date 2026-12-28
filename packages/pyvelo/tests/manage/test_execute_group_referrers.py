import copy
from pathlib import Path
from typing import Final

from change_sets import sets_in_order
from draft_helpers import stored_object
from execute_helpers import chain, converged, run, store_text, u1_applied
from fake_vco import UPDATE, FakeVco, rpc
from fake_vco_behaviours import Row, group_ids_used
from fake_vco_groups import DELETE_GROUP
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from schedule_helpers import load

GROUP: Final = "ut1-guest-blocked"
GROUP_DELETE: Final = "u4-3-group-delete"
FOREIGN_PROFILE: Final = 900001
FOREIGN_MODULE: Final = 900002


def only_rules_on(data: Row, group: str) -> Row:
    kept = copy.deepcopy(data)
    for segment in kept["segments"]:
        segment["outbound"] = [
            rule
            for rule in segment["outbound"]
            if group in group_ids_used(rule.get("match"))
        ]
    return kept


def add_foreign_rule(fake: FakeVco) -> None:
    group = stored_object(fake, GROUP)
    (spoke,) = (
        c for c in fake.store.configurations.values() if c["name"] == "ut1-spoke"
    )
    shape = copy.deepcopy(fake.store.module_row(spoke["id"], "firewall"))
    held = shape["refs"][ADDRESS_GROUP_REF]
    shape.update(
        id=FOREIGN_MODULE,
        configurationId=FOREIGN_PROFILE,
        data=only_rules_on(shape["data"], group["logicalId"]),
        refs={
            ADDRESS_GROUP_REF: [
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
    sets = sets_in_order()
    stop = [name for name, _ in sets].index(GROUP_DELETE)
    fake, state = await u1_applied(tmp_path)
    async for applied in chain(fake, state, sets[:stop]):
        assert applied.report.ok, applied.name
    add_foreign_rule(fake)
    after = load(sets[stop][1])

    stopped = await run(fake, after, state)

    assert stopped.executed is not None
    assert stopped.executed.stop is not None
    assert stopped.executed.stop.rendered == f"delete AddressGroup {GROUP}"
    assert stopped.executed.stop.reason == (
        f"the call failed: address group {GROUP} is still in use: a rule that this"
        " run does not change uses it, or no rule does, but the firewall or business"
        " policy of a profile or edge still refers to it; remove the rule, or, if"
        " there is none, save any change to that firewall or business policy; nothing"
        " sent"
    )
    assert not stopped.ok
    spoke = store_text(state)["lab/resources/profiles/ut1-spoke.yaml"]
    assert "guest-blocked" not in spoke
    assert fake.count(DELETE_GROUP) == 1

    remove_foreign_rule(fake)
    resumed = await run(fake, after, state)
    assert resumed.ok
    assert fake.count(DELETE_GROUP) == 2
    assert GROUP not in {o["name"] for o in fake.store.objects.values()}
    assert await converged(fake, after, state)
