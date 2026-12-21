from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID

import pytest
from api_tokens import TOKEN
from compiler_examples import ADDRESSES, PREFIX, claim_for, create_group
from compiler_execution import approve
from compiler_graphs import EMPTY, ORIGIN
from compiler_publication import CAPS, WINDOW, Scenario, scenario
from compiler_readings import TENANT, RecordedReader, consistent_reader
from fake_vco_groups import INSERT_GROUP
from fake_vco_renames import UPDATE_GROUP
from lab_vco import ENTERPRISE
from pyvelo.config import publication
from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.compose import Selection
from pyvelo.config.compiler.execute import RefusalError
from pyvelo.config.compiler.journal import BindCreated, RecoveryEvidence
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.ledger import open_ledger
from pyvelo.config.compiler.observe import observe
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.registry import Selector
from pyvelo.config.compiler.review import Review
from pyvelo.config.publication import GroupLimit, Settings, connect
from pyvelo.config.publication.__main__ import main
from pyvelo.core.identity import EdgeIdentity
from pyvelo.testing import make_transport


@pytest.fixture
def reader(monkeypatch: pytest.MonkeyPatch) -> RecordedReader:
    result = consistent_reader()
    monkeypatch.setattr(
        publication, "get_vco_credentials", lambda _: (TENANT.connection_key, TOKEN)
    )
    monkeypatch.setattr(
        publication, "_new_transport", lambda: make_transport(result.answer)
    )
    return result


def _settings() -> Settings:
    return Settings(
        tenant=TENANT, capabilities=CAPS, permissions="writer", policy="restricted"
    )


def _workspace(root: Path) -> list[str]:
    authoring = root / "source"
    authoring.mkdir()
    (authoring / "main.yaml").write_text(f"""version: 2
kind: Target
key: test
spec:
  connection: {TENANT.connection_key}
  enterprise: "{ENTERPRISE}"
---
version: 2
kind: AddressGroup
key: quarantine
ensure: present
spec:
  name: Quarantine
  addresses: {{include: [203.0.113.0/24]}}
""")
    config = root / "contract.json"
    config.write_text(_settings().model_dump_json())
    return [str(authoring), "--contract", str(config), "--ledger", str(root / "db")]


def _approve(digest: str) -> list[str]:
    return [
        "--approve",
        digest,
        "--expires",
        (datetime.now(UTC) + timedelta(minutes=30)).isoformat(),
    ]


def test_command_requires_the_exact_review_and_replans_without_replaying(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    plan = capsys.readouterr().out
    assert "allocate_group" in plan
    assert "document 2" in plan
    digest = plan.splitlines()[0]
    assert not reader.fake.count(INSERT_GROUP)
    assert main(["apply", *args, *_approve("0" * 64)]) != 0
    assert not reader.fake.count(INSERT_GROUP)
    _ = capsys.readouterr()
    assert main(["apply", *args, *_approve(digest)]) == 0
    report = capsys.readouterr().out
    assert "stored" in report
    assert "unverified" in report
    assert reader.fake.count(INSERT_GROUP) == 1
    assert main(["apply", *args, *_approve(digest)]) != 0
    assert reader.fake.count(INSERT_GROUP) == 1
    assert not reader.fake.count("edge/getEdgeConfigurationStack")


def test_command_resume_reopens_the_persisted_run_without_a_second_create(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    reader.fake.lose_next(INSERT_GROUP)
    assert main(["apply", *args, *_approve(digest)]) != 0
    with open_ledger(tmp_path / "db", workspace="test") as store:
        (pending,) = store.pending(TENANT)
    identifier = str(pending.key.run.value)
    assert identifier in capsys.readouterr().out
    assert main(["resume", *args, "--run", identifier]) != 0
    assert "uncertain_create" in capsys.readouterr().out
    assert reader.fake.count(INSERT_GROUP) == 1


async def test_client_recovery_binds_only_an_authenticated_identity(
    tmp_path: Path, reader: RecordedReader
) -> None:
    intent = create_group()
    assert intent.target
    intent = replace(intent, target=replace(intent.target, enterprise=ENTERPRISE))
    with open_ledger(tmp_path / "db", workspace="test") as store:
        async with connect(intent, store, _settings()) as session:
            plan = await session.plan()
            assert isinstance(plan, Review)
            reader.fake.lose_next(INSERT_GROUP)
            stopped = await session.execute(plan, approve(plan))
            (attempt,) = store.pending(TENANT)
            assert attempt.sending_at
            assert isinstance(await session.resume(stopped.run), Blocked)
            assert reader.fake.count(INSERT_GROUP) == 1
        reading = await observe(reader, inventory_needs(TENANT))
        assert reading.identities
        created = max(
            reading.identities.address_groups.identities(), key=lambda item: item.id
        )
        decision = BindCreated(
            attempt.key,
            stopped.revision,
            int(store.clock()) + 300,
            UUID(int=925),
            created,
        )
        async with connect(intent, store, _settings()) as session:
            assert isinstance(
                await session.resume(stopped.run, approval=decision), Blocked
            )
        proof = RecoveryEvidence(frozenset({decision}))
        async with connect(intent, store, _settings(), recovery=proof) as session:
            recovered = await session.resume(stopped.run, approval=decision)
            assert isinstance(recovered, Review)
            assert not recovered.dag.nodes
            assert not store.pending(TENANT)
            assert reader.fake.count(INSERT_GROUP) == 1


def _limits(case: Scenario) -> tuple[GroupLimit, ...]:
    return tuple(
        GroupLimit(
            edge_id=edge.resolver_identity.id,
            logical_id=edge.resolver_identity.logical_id,
            limit=3,
        )
        for edge in case.edges
        if isinstance(edge, External)
        and isinstance(edge.resolver_identity, EdgeIdentity)
    )


async def test_session_publishes_and_verifies_a_dependent_firewall(
    tmp_path: Path, reader: RecordedReader
) -> None:
    case = await scenario()
    intent = case.plan.intent
    assert intent.target
    intent = replace(intent, target=replace(intent.target, enterprise=ENTERPRISE))
    limits = _limits(case)
    settings = _settings().model_copy(update={"group_limits": limits})
    stale = limits[0].model_copy(update={"logical_id": UUID(int=825)})
    unverified = settings.model_copy(update={"group_limits": (stale, *limits[1:])})
    with open_ledger(tmp_path / "db", workspace="test") as store:
        lease = store.acquire(TENANT, 0, "setup", store.writer_deadline())
        store.adopt(lease, case.baseline.bindings, case.baseline.previous)
        store.release(lease)
        async with connect(intent, store, unverified) as session:
            with pytest.raises(RefusalError, match="replaced"):
                await session.plan()
        before = reader.fake.count("edge/getEdgeConfigurationStack")
        async with connect(intent, store, settings) as session:
            plan = await session.plan()
            assert isinstance(plan, Review)
            assert reader.fake.count("edge/getEdgeConfigurationStack") - before == len(
                case.edges
            )
            receipt = await session.execute(plan, approve(plan))
            assert receipt.stored, receipt.reason
            assert receipt.sent == 2
            assert reader.fake.count(INSERT_GROUP) == 1
            assert not store.pending(TENANT)


def test_edited_source_invalidates_the_command_approval(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    source = tmp_path / "source" / "main.yaml"
    source.write_text(source.read_text() + "\n")
    assert main(["apply", *args, *_approve(digest)]) != 0
    assert "review_required" in capsys.readouterr().err
    assert not reader.fake.count(INSERT_GROUP)


def test_read_permission_cannot_be_promoted_by_approving_the_digest(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    settings = _settings().model_copy(update={"permissions": "read"})
    (tmp_path / "contract.json").write_text(settings.model_dump_json())
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    assert main(["apply", *args, *_approve(digest)]) != 0
    assert "review_required" in capsys.readouterr().err
    assert not reader.fake.count(INSERT_GROUP)


def test_resume_can_find_an_interrupted_run_and_approve_the_remaining_review(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    reader.fake.fail_next(INSERT_GROUP)
    assert main(["apply", *args, *_approve(digest)]) != 0
    with open_ledger(tmp_path / "db", workspace="test") as store:
        (pending,) = store.pending(TENANT)
    _ = capsys.readouterr()
    assert main(["resume", *args]) == 0
    output = capsys.readouterr().out
    new_digest = output.splitlines()[0]
    assert new_digest != digest
    assert str(pending.key.run.value) in output
    assert reader.fake.count(INSERT_GROUP) == 1
    assert (
        main(
            [
                "apply",
                *args,
                "--from-run",
                str(pending.key.run.value),
                *_approve(new_digest),
            ]
        )
        == 0
    )
    assert reader.fake.count(INSERT_GROUP) == 2


@pytest.mark.parametrize("field", ["tenant", "capabilities", "policy"])
def test_apply_rechecks_installation_evidence_before_sending(
    tmp_path: Path,
    reader: RecordedReader,
    capsys: pytest.CaptureFixture[str],
    field: str,
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    settings = _settings()
    if field == "tenant":
        changed = settings.model_copy(
            update={"tenant": replace(TENANT, enterprise_id=TENANT.enterprise_id + 1)}
        )
    elif field == "capabilities":
        changed = settings.model_copy(
            update={"capabilities": replace(CAPS, release="unverified")}
        )
    else:
        changed = settings.model_copy(update={"policy": "revised"})
    (tmp_path / "contract.json").write_text(changed.model_dump_json())
    assert main(["apply", *args, *_approve(digest)]) != 0
    assert not reader.fake.count(INSERT_GROUP)
    errors = capsys.readouterr().err
    assert ENTERPRISE not in errors
    assert TOKEN not in errors
    assert TENANT.connection_key not in errors


def test_expired_approval_never_reaches_the_writer(
    tmp_path: Path, reader: RecordedReader, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _workspace(tmp_path)
    assert main(["plan", *args]) == 0
    digest = capsys.readouterr().out.splitlines()[0]
    approval = _approve(digest)
    approval[-1] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    assert main(["apply", *args, *approval]) != 0
    assert "review_required" in capsys.readouterr().err
    assert not reader.fake.count(INSERT_GROUP)


async def test_recovery_reproposes_unsettled_inventory_bindings_for_approval(
    tmp_path: Path, reader: RecordedReader
) -> None:
    case = await scenario()
    pin = case.baseline.bindings[1]
    selected = Selection(
        pin.entity.key, Selector(name=pin.external.resolver_identity.name), ORIGIN
    )
    intent = create_group()
    assert intent.target
    intent = replace(
        intent,
        target=replace(intent.target, enterprise=ENTERPRISE, inventory=(selected,)),
    )
    with open_ledger(tmp_path / "db", workspace="test") as store:
        async with connect(intent, store, _settings()) as session:
            plan = await session.plan()
            assert isinstance(plan, Review)
            reader.fake.fail_next(INSERT_GROUP)
            stopped = await session.execute(plan, approve(plan))
            assert not stopped.stored
            resumed = await session.resume(stopped.run)
            assert isinstance(resumed, Review)
            assert pin in resumed.baseline.reviewed
            assert not store.snapshot(TENANT).bindings
            assert resumed.digest != plan.digest
            assert reader.fake.count(INSERT_GROUP) == 1


async def test_existing_membership_needs_reviewed_exclusive_coordination(
    tmp_path: Path, reader: RecordedReader
) -> None:
    case = await scenario()
    settings = _settings().model_copy(update={"group_limits": _limits(case)})
    assert EMPTY.target
    intent = replace(
        EMPTY,
        target=replace(EMPTY.target, enterprise=ENTERPRISE),
        claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),),
    )
    with open_ledger(tmp_path / "db", workspace="test") as store:
        lease = store.acquire(TENANT, 0, "setup", store.writer_deadline())
        store.adopt(lease, case.baseline.bindings, case.baseline.previous)
        store.release(lease)
        async with connect(intent, store, settings) as session:
            plan = await session.plan()
            assert isinstance(plan, Review)
            assert (
                f"AddressGroup {case.baseline.bindings[0].external.native_id}"
                in plan.render()
            )
            assert "exclusive" in plan.render()
            stopped = await session.execute(plan, approve(plan))
            assert not stopped.sent
            assert not reader.fake.count(UPDATE_GROUP)

        guarded = settings.model_copy(update={"exclusive_window": WINDOW})
        contract = Settings.model_validate_json(
            guarded.model_dump_json(), extra="forbid"
        )
        async with connect(intent, store, contract) as session:
            approved = await session.plan()
            assert isinstance(approved, Review)
            assert plan.digest != approved.digest
            assert not approved.admission
            late = replace(
                approve(approved),
                expires=datetime.fromtimestamp(WINDOW.expires_at + 1, UTC),
            )
            assert not (await session.execute(approved, late)).sent
            stored = await session.execute(approved, approve(approved))
            assert stored.stored, stored.reason
            assert reader.fake.count(UPDATE_GROUP) == 1
