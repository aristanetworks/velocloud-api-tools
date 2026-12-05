from typing import Final

from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import Edit, Set
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.schedule import Plan
from pyvelo.engine.secrets import Decrypt, SecretRun
from secret_support import fake_decrypt, provider_of, refusing_decrypt
from segment_helpers import GLOBAL, ds_entry

CIPHER: Final = "{ENCRYPTED}x"
SNMP: Final = Path((FieldStep("snmp"), FieldStep("snmpv2c")))
COMMUNITY: Final = SNMP.child(FieldStep("community"))
LISTED: Final = SNMP.child(FieldStep("communityList"))
REFERENCE: Final[Json] = {"snmp": {"snmpv2c": {"community": {"_secret": "k"}}}}
BOTH: Final[Json] = {
    "snmp": {"snmpv2c": {"communityList": [{"_secret": "ka"}, {"_secret": "kb"}]}}
}


def stored(community: Json = CIPHER, listed: list[Json] | None = None) -> Json:
    return {
        "segments": [ds_entry(GLOBAL)],
        "snmp": {
            "snmpv2c": {
                "enabled": True,
                "community": community,
                "communityList": [] if listed is None else listed,
                "allowedIp": [],
            }
        },
    }


def run_of(answers: dict[str, str], decrypt: Decrypt) -> SecretRun:
    return SecretRun(provider_of(answers), decrypt)


def edits(data: Json, document: Json, ctx: Context) -> tuple[Edit, ...]:
    return plan_row("deviceSettings", data, document, ctx).edits


def at(found: tuple[Edit, ...], path: Path) -> list[Edit]:
    return [edit for edit in found if edit.path == path]


def configuration(data: Json, document: Json, run: SecretRun) -> Plan:
    return plan_configuration(
        "profile",
        100,
        {"deviceSettings": Unit("deviceSettings", 10, 5, data, {})},
        {"deviceSettings": document},
        Facts(),
        Context(secrets=run),
    )


async def test_an_equal_reference_plans_nothing_after_resolve() -> None:
    run = run_of({"k": "pw"}, fake_decrypt({CIPHER: "pw"}))
    ctx = Context(secrets=run)
    assert edits(stored(), REFERENCE, ctx) != ()
    await run.resolve()
    assert at(edits(stored(), REFERENCE, ctx), COMMUNITY) == []


async def test_a_different_reference_plans_one_set() -> None:
    run = run_of({"k": "pw"}, fake_decrypt({CIPHER: "old"}))
    ctx = Context(secrets=run)
    _ = edits(stored(), REFERENCE, ctx)
    await run.resolve()
    (found,) = edits(stored(), REFERENCE, ctx)
    assert isinstance(found, Set)
    assert found.path == COMMUNITY
    assert found.after == {"_secret": "k"}


async def test_a_missing_key_is_refused_secret_unavailable() -> None:
    run = run_of({}, fake_decrypt({CIPHER: "pw"}))
    _ = configuration(stored(), REFERENCE, run)
    await run.resolve()
    plan = configuration(stored(), REFERENCE, run)
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data) == ("secret_unavailable", {"key": "k"})
    assert "pw" not in repr(plan)


async def test_an_unreadable_secret_is_refused_secret_unreadable() -> None:
    run = run_of({"k": "pw"}, refusing_decrypt)
    _ = configuration(stored(), REFERENCE, run)
    await run.resolve()
    plan = configuration(stored(), REFERENCE, run)
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data) == ("secret_unreadable", {"key": "k"})
    assert CIPHER not in repr(plan)


async def test_without_a_run_a_reference_still_plans_a_set() -> None:
    (found,) = edits(stored(), REFERENCE, Context())
    assert isinstance(found, Set)
    assert found.path == COMMUNITY


async def test_a_list_secret_compares_each_item() -> None:
    held = stored(listed=["{ENCRYPTED}a", "{ENCRYPTED}b"])
    plain = {"{ENCRYPTED}a": "pa", "{ENCRYPTED}b": "pb"}
    run = run_of({"ka": "pa", "kb": "pb"}, fake_decrypt(plain))
    ctx = Context(secrets=run)
    _ = edits(held, BOTH, ctx)
    await run.resolve()
    assert edits(held, BOTH, ctx) == ()
    changed = run_of(
        {"ka": "pa", "kb": "pb"}, fake_decrypt({**plain, "{ENCRYPTED}b": "x"})
    )
    ctx = Context(secrets=changed)
    _ = edits(held, BOTH, ctx)
    await changed.resolve()
    found = edits(held, BOTH, ctx)
    assert found != ()
    assert all(edit.path.steps[:3] == LISTED.steps for edit in found)


async def test_nothing_stored_and_a_missing_key_is_refused_secret_unavailable() -> None:
    run = run_of({}, fake_decrypt({}))
    _ = configuration(stored(community=None), REFERENCE, run)
    await run.resolve()
    plan = configuration(stored(community=None), REFERENCE, run)
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data) == ("secret_unavailable", {"key": "k"})


async def test_an_equal_pinned_reference_keeps_the_stored_value() -> None:
    run = run_of({"k": "pw"}, fake_decrypt({CIPHER: "pw"}))
    ctx = Context(secrets=run)
    pinned: Json = {"snmp": {"snmpv2c": {"community": {"_pin": {"_secret": "k"}}}}}
    _ = plan_row("deviceSettings", stored(), pinned, ctx)
    await run.resolve()
    planned = plan_row("deviceSettings", stored(), pinned, ctx)
    assert at(planned.edits, COMMUNITY) == []
    assert planned.reading.pins == (COMMUNITY,)
    assert planned.payload == stored()


async def test_a_list_longer_than_stored_with_a_missing_key_is_refused() -> None:
    held = stored(listed=["{ENCRYPTED}a"])
    run = run_of({"ka": "pa"}, fake_decrypt({"{ENCRYPTED}a": "pa"}))
    _ = configuration(held, BOTH, run)
    await run.resolve()
    plan = configuration(held, BOTH, run)
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data) == ("secret_unavailable", {"key": "kb"})
