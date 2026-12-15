from pathlib import Path
from typing import cast

import httpx2
import pytest
from fake_vco import CLONE, FakeVco
from fake_vco_behaviours import NotModelled
from lab_stages import WRITE_CHECKS, entries, snapshot, stage_json
from pyvelo.client.schemas.edge import SetEdgeEnterpriseConfiguration
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.client.schemas.profiles import CreateProfile
from pyvelo.config.observe import observe
from pyvelo.config.ownership import Kind
from pyvelo.config.read import read_snapshot, render_observations
from pyvelo.config.snapshot import OBJECT_ROW, Snapshot

GOLDENS = Path(__file__).parent / "lab_reads"
CLONE_STAGE = "07-firewall-on-create.0-setup"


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


async def test_a_cloned_profile_reads_as_the_clone_capture() -> None:
    fake = FakeVco()
    _ = await fake.client().create_enterprise_profile(CreateProfile(name="x"))
    found = await observed(fake, {"Profile": frozenset({"x"})})
    captured = snapshot(CLONE_STAGE, WRITE_CHECKS)
    expected = render_observations(read_snapshot(captured))
    assert render_observations(read_snapshot(found)) == expected.replace("chk-7-p", "x")


async def test_the_fake_caps_its_calls() -> None:
    client = FakeVco().client()
    for _ in range(2000):
        _ = await client.get_enterprise(GetEnterprise())
    with pytest.raises(AssertionError, match="more than 2000 calls"):
        _ = await client.get_enterprise(GetEnterprise())


async def test_lose_next_and_fail_next_hit_the_nth_request() -> None:
    fake = FakeVco()
    client = fake.client()
    fake.lose_next(CLONE, nth=2)
    _ = await client.create_enterprise_profile(CreateProfile(name="a"))
    with pytest.raises(httpx2.ReadTimeout):
        _ = await client.create_enterprise_profile(CreateProfile(name="b"))
    assert {"a", "b"} <= {c["name"] for c in fake.store.configurations.values()}
    fake.fail_next(CLONE, nth=2)
    _ = await client.create_enterprise_profile(CreateProfile(name="c"))
    with pytest.raises(Exception, match="simulated failure"):
        _ = await client.create_enterprise_profile(CreateProfile(name="d"))
    assert "d" not in {c["name"] for c in fake.store.configurations.values()}
    assert fake.count(CLONE) == 4


async def test_moving_an_edge_is_not_modelled() -> None:
    fake = FakeVco("17-spoke-edges")
    with pytest.raises(NotModelled, match="setEdgeEnterpriseConfiguration"):
        _ = await fake.client().set_edge_enterprise_configuration(
            SetEdgeEnterpriseConfiguration(edge_id=7591, configuration_id=11869)
        )
    assert fake.calls[-1][0] == "edge/setEdgeEnterpriseConfiguration"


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
