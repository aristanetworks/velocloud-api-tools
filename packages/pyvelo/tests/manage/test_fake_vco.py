from pathlib import Path
from typing import cast

import httpx2
import pytest
from fake_vco import CLONE, FakeVco
from lab_replay import lab_clone
from lab_stages import entries, stage_json
from pyvelo.client.schemas.edge import SetEdgeEnterpriseConfiguration
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.client.schemas.profiles import CreateProfile
from pyvelo.manage.observe import observe
from pyvelo.manage.ownership import Kind
from pyvelo.manage.read import read_snapshot, render_observations
from pyvelo.manage.snapshot import OBJECT_ROW, Snapshot

GOLDENS = Path(__file__).parent / "lab_reads"


async def observed(fake: FakeVco, names: dict[Kind, frozenset[str]]) -> Snapshot:
    return await observe(fake.client(), enterprise="example", names=names, ids={})


def names_of(stage: str) -> dict[Kind, frozenset[str]]:
    found = stage_json(stage)
    groups = cast("list[dict[str, str]]", found["address_groups"])
    return {
        "Profile": frozenset(entries(found, "profiles")),
        "Edge": frozenset(entries(found, "edges")),
        "AddressGroup": frozenset(g["name"] for g in groups),
    }


@pytest.mark.parametrize(
    "stage",
    [
        "02-hub-profile-created",
        "04-hub-edge-provisioned",
        "07-spoke-profile-created",
        "08-hub-designated",
        "17-spoke-edges",
        "32-baseline-s3a",
    ],
)
async def test_the_fake_reads_as_its_stage(stage: str) -> None:
    found = await observed(FakeVco(stage), names_of(stage))
    assert (
        render_observations(read_snapshot(found))
        == (GOLDENS / f"{stage}.txt").read_text()
    )


async def test_a_cloned_profile_reads_as_the_lab_clone() -> None:
    fake = FakeVco()
    _ = await fake.client().configuration.create_enterprise_profile.send(
        CreateProfile(name="x")
    )
    found = await observed(fake, {"Profile": frozenset({"x"})})
    expected = render_observations(read_snapshot(lab_clone()))
    assert render_observations(read_snapshot(found)) == expected.replace("ut1-hub", "x")


async def test_the_fake_caps_its_calls() -> None:
    client = FakeVco().client()
    for _ in range(2000):
        _ = await client.enterprise.get_enterprise.send(GetEnterprise())
    with pytest.raises(AssertionError, match="more than 2000 calls"):
        _ = await client.enterprise.get_enterprise.send(GetEnterprise())


async def test_lose_next_and_fail_next_hit_the_nth_request() -> None:
    fake = FakeVco()
    client = fake.client()
    fake.lose_next(CLONE, nth=2)
    _ = await client.configuration.create_enterprise_profile.send(
        CreateProfile(name="a")
    )
    with pytest.raises(httpx2.ReadTimeout):
        _ = await client.configuration.create_enterprise_profile.send(
            CreateProfile(name="b")
        )
    assert {"a", "b"} <= {c["name"] for c in fake.store.configurations.values()}
    fake.fail_next(CLONE, nth=2)
    _ = await client.configuration.create_enterprise_profile.send(
        CreateProfile(name="c")
    )
    with pytest.raises(Exception, match="simulated failure"):
        _ = await client.configuration.create_enterprise_profile.send(
            CreateProfile(name="d")
        )
    assert "d" not in {c["name"] for c in fake.store.configurations.values()}
    assert fake.count(CLONE) == 4


async def test_moving_an_edge_puts_its_stack_on_the_new_profile() -> None:
    fake = FakeVco("17-spoke-edges")
    _ = await fake.client().edge.set_edge_enterprise_configuration.send(
        SetEdgeEnterpriseConfiguration(edge_id=7591, configuration_id=11869)
    )
    assert fake.calls[-1][0] == "edge/setEdgeEnterpriseConfiguration"
    assert fake.store.stacks[7591].profile == 11869


def test_a_service_row_carries_the_captured_keys() -> None:
    fake = FakeVco("17-spoke-edges")
    body = {"jsonrpc": "2.0", "id": 1, "method": "enterprise/getEnterpriseServices"}
    request = httpx2.Request("POST", "https://vco.example.invalid/portal/", json=body)
    answered = {r["id"]: r for r in fake(request).json()["result"]}
    captured = cast("list[dict[str, object]]", stage_json("17-spoke-edges")["services"])
    held = [row for row in captured if row["id"] in answered]
    assert {"edgeHub", "cloudSecurityService"} <= {row["type"] for row in held}
    for row in held:
        assert answered[row["id"]].keys() & OBJECT_ROW == row.keys()
