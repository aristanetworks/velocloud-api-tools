import copy
from typing import Final

import pytest
from execute_helpers import configuration_named, writes
from fake_vco import UPDATE, FakeVco, held
from pyvelo.manage.draft import DraftError, edit

PROFILE: Final = "ut1-spoke"
SERVICE: Final = "zscaler-arista-demo"
SECOND: Final = "zscaler-second"


@pytest.fixture
def fake(fake: FakeVco) -> FakeVco:
    services = [
        row
        for row in fake.store.objects.values()
        if row["type"] == "cloudSecurityService"
    ]
    for number, name, automatic in ((9001, SECOND, True), (9002, "manual", False)):
        row = copy.deepcopy(services[0])
        row |= {"id": number, "name": name, "logicalId": f"service-{number}"}
        row["data"]["config"]["automateDeployment"] = automatic
        fake.store.objects[number] = row
    return fake


async def test_a_service_is_turned_off_and_another_chosen(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        security = (await draft.profile(PROFILE)).cloud_security
        assert (security.is_on, security.service) == (True, SERVICE)
        security.turn_off()
        assert [str(change) for change in (await draft.plan()).changes] == [
            f"- cloud_security.service (was {SERVICE})",
        ]
        _ = await draft.apply()
        assert not security.is_on
        security.service = SECOND
        assert "cloud_security" in str(await draft.plan())
        _ = await draft.apply()
        assert (security.is_on, security.service) == (True, SECOND)
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE] * 2


@pytest.mark.parametrize(
    ("service", "told"),
    [
        (SECOND, f"turn cloud security off, apply, then choose {SECOND}"),
        ("manual", "service manual is not set for automated deployment"),
        ("nothing", f"there is: {SERVICE}, {SECOND}"),
    ],
)
async def test_a_service_that_cannot_be_used_is_refused(
    fake: FakeVco, service: str, told: str
) -> None:
    async with edit(fake.client()) as draft:
        security = (await draft.profile(PROFILE)).cloud_security
        security.service = service
        plan = await draft.plan()
        assert plan.refused[0].startswith(f"profile {PROFILE}: cloud_security.service:")
        assert told in plan.refused[0]
        with pytest.raises(DraftError):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_a_service_has_no_value_while_cloud_security_is_off(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        security = (await draft.profile(PROFILE)).cloud_security
        security.turn_off()
        with pytest.raises(DraftError, match="cloud_security is off"):
            _ = security.service


async def test_a_service_stored_while_cloud_security_is_off_cannot_be_switched(
    fake: FakeVco,
) -> None:
    settings = held(fake, configuration_named(fake, PROFILE), "deviceSettings")
    settings["data"]["segments"][0]["css"]["enabled"] = False
    async with edit(fake.client()) as draft:
        security = (await draft.profile(PROFILE)).cloud_security
        security.service = SECOND
        (told,) = (await draft.plan()).refused
        assert f"choose {SERVICE}, apply, turn cloud security off, apply" in told
        security.service = SERVICE
        assert (await draft.plan()).refused == ()
