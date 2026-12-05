from typing import Final

import pytest
from engine_save_support import world
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.json import Json
from pyvelo.engine.secrets import SecretCounts
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG, DS_ID
from secret_support import provider_of

CIPHERTEXT: Final = "{ENCRYPTED}x"
DOCUMENT: Final[Json] = {"snmp": {"snmpv2c": {"community": {"_secret": "k"}}}}
TARGET: Final = ModuleTarget(profile_id=CONFIG)


def with_community(plain: str) -> MockVcoClient:
    client = world()
    client.store.object_store.ciphertexts[CIPHERTEXT] = plain
    client.store.rows[DS_ID]["data"]["snmp"] = {
        "snmpv2c": {
            "enabled": True,
            "community": CIPHERTEXT,
            "communityList": [],
            "allowedIp": [],
        }
    }
    return client


def modules_written(steps: tuple[tuple[object, ...], ...]) -> list[str]:
    return [s.module for r in steps for s in r if isinstance(s, ModuleStep)]


async def test_a_document_with_an_equal_reference_plans_nothing() -> None:
    planned = await plan_configuration_document(
        with_community("st0red-pw"),
        TARGET,
        {"deviceSettings": DOCUMENT},
        secrets=provider_of({"k": "st0red-pw"}),
    )
    assert "deviceSettings" not in modules_written(planned.plan.rounds)
    assert planned.secrets is not None
    assert planned.secrets.counts == SecretCounts(asks=1, decrypts=1)


async def test_a_document_with_a_different_reference_plans_one_write() -> None:
    planned = await plan_configuration_document(
        with_community("st0red-pw"),
        TARGET,
        {"deviceSettings": DOCUMENT},
        secrets=provider_of({"k": "0ther-pw"}),
    )
    assert modules_written(planned.plan.rounds) == ["deviceSettings"]
    assert planned.secrets is not None
    assert planned.secrets.counts == SecretCounts(asks=1, decrypts=1)
    assert "0ther-pw" not in repr(planned)


async def test_an_enterprise_plan_resolves_service_secrets() -> None:
    pytest.skip("RADIUS and TACACS arrive with their kinds")
