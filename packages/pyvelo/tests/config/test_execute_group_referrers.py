from pathlib import Path
from typing import Final

from change_sets import CHANGES
from execute_helpers import converged, run, store_text
from fake_vco import FakeVco
from schedule_helpers import HUB_AND_SPOKES, load

GROUP: Final = "ut1-guest-blocked"
DELETE_GROUP: Final = "enterprise/deleteObjectGroup"
FOREIGN_PROFILE: Final = 900001
FOREIGN_MODULE: Final = 900002


def add_foreign_rule(fake: FakeVco) -> None:
    (group,) = (o for o in fake.store.objects.values() if o["name"] == GROUP)
    fake.store.add_configuration(
        {
            "id": FOREIGN_PROFILE,
            "name": "foreign-profile",
            "modules": [
                {
                    "id": FOREIGN_MODULE,
                    "name": "firewall",
                    "data": {
                        "segments": [
                            {
                                "outbound": [
                                    {"match": {"dAddressGroup": group["logicalId"]}}
                                ]
                            }
                        ]
                    },
                }
            ],
        }
    )


async def test_deleting_a_group_a_foreign_rule_uses_stops_with_the_reason(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, load(HUB_AND_SPOKES), tmp_path)).ok
    for name in ("u2-1-adds", "u2-2-bgp-delete", "u3-new-spoke", "u4-1-groups"):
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
    assert fake.count(DELETE_GROUP) == 2

    fake.store.rows[FOREIGN_MODULE]["data"] = {"segments": [{"outbound": []}]}
    resumed = await run(fake, after, tmp_path)
    assert resumed.ok
    assert fake.count(DELETE_GROUP) == 3
    assert GROUP not in {o["name"] for o in fake.store.objects.values()}
    assert await converged(fake, after, tmp_path)
