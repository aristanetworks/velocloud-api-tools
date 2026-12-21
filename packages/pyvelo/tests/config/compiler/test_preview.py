import json
import sqlite3
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import pytest
from api_tokens import TOKEN
from compiler_examples import ADDRESSES, PREFIX, claim_for, create_group
from compiler_graphs import EMPTY
from compiler_publication import CAPS, WINDOW, group_limits, scenario
from compiler_readings import TENANT, consistent_reader
from execute_helpers import writes
from lab_vco import ENTERPRISE
from pyvelo.client.exceptions import VcoCredentialsError
from pyvelo.config import __main__ as cli
from pyvelo.config import publication
from pyvelo.config.__main__ import main
from pyvelo.config.compiler import preview as inspection
from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.baseline import Baseline
from pyvelo.config.compiler.claims import ExactMembers, Excludes
from pyvelo.config.compiler.compose import Intent, Selection
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ledger import open_ledger
from pyvelo.config.compiler.preview import preview, render_preview
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.registry import Selector
from pyvelo.config.compiler.review import EvidenceSet
from pyvelo.config.publication import GroupLimit, Settings
from pyvelo.config.publication import __main__ as commands
from pyvelo.testing import make_transport


def _settings(*limits: GroupLimit) -> Settings:
    return Settings(
        tenant=TENANT,
        capabilities=CAPS,
        permissions="read",
        policy="inspect",
        group_limits=limits,
    )


def _arguments(root: Path) -> list[str]:
    directory = root / "source"
    directory.mkdir()
    source = directory / "main.yaml"
    source.write_text(f"""version: 2
kind: Target
key: test
spec:
  connection: {TENANT.connection_key}
  enterprise: "{ENTERPRISE}"
---
version: 2
kind: AddressGroup
key: additional
ensure: present
spec:
  name: Additional
  addresses: {{exact: [203.0.113.0/24]}}
  domains: {{exact: []}}
""")
    manifest = root / "digests.json"
    manifest.write_text(
        json.dumps({source.name: sha256(source.read_bytes()).hexdigest()})
    )
    contract = root / "contract.json"
    contract.write_text(_settings().model_dump_json())
    return [
        "preview",
        str(directory),
        "--manifest",
        str(manifest),
        "--contract",
        str(contract),
    ]


def test_preview_bypasses_the_legacy_loader_and_preserves_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reader = consistent_reader()
    args = _arguments(tmp_path)
    ledger = tmp_path / "ledger"
    with open_ledger(ledger, workspace="test") as store:
        lease = store.acquire(TENANT, 0, "setup", int(store.clock()) + 60)
        store.release(lease)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    assert main(args, reader.client) == 0
    report = capsys.readouterr().out
    assert "unclaimed" in report
    assert "allocate_group" in report
    assert "Additional" not in report
    assert ENTERPRISE not in report
    assert main([*args, "--ledger", str(ledger)], reader.client) == 0
    assert not writes(reader.fake)
    assert {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} == before


def test_preview_requires_evidence_and_never_initializes_expected_history(
    tmp_path: Path,
) -> None:
    reader = consistent_reader()
    args = _arguments(tmp_path)
    assert main(args[:-2], reader.client) == 4
    ledger = tmp_path / "missing"
    assert main([*args, "--ledger", str(ledger)], reader.client) == 4
    assert not ledger.exists()
    ledger.write_bytes(b"unreadable")
    assert main([*args, "--ledger", str(ledger)], reader.client) == 4
    assert ledger.read_bytes() == b"unreadable"
    assert not reader.fake.calls


@pytest.mark.parametrize(
    "failure",
    [
        "digest",
        "extra",
        "duplicate",
        "relative",
        "upper",
        "v1",
        "internal",
        "encoding",
        "array",
    ],
)
def test_invalid_workspace_is_rejected_before_observation(
    tmp_path: Path, failure: str, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _arguments(tmp_path)
    directory, manifest = Path(args[1]), Path(args[3])
    source = directory / "main.yaml"
    if failure == "v1":
        source.write_text("version: 1\nkind: AddressGroup\n")
        manifest.write_text(
            json.dumps({source.name: sha256(source.read_bytes()).hexdigest()})
        )
    elif failure == "digest":
        source.write_text("# changed")
    elif failure == "extra":
        (directory / "extra.YML").write_text("kind: Profile")
    elif failure == "duplicate":
        manifest.write_text('{"main.yaml":"bad",' + manifest.read_text()[1:])
    elif failure == "relative":
        manifest.write_text(manifest.read_text().replace("main.yaml", "./main.yaml"))
    elif failure == "upper":
        manifest.write_text(
            json.dumps({source.name: sha256(source.read_bytes()).hexdigest().upper()})
        )
    elif failure == "internal":
        args[3] = str(manifest.rename(directory / "digests.json"))
    elif failure == "encoding":
        manifest.write_bytes(b"\xff")
    else:
        manifest.write_text("[]")
    reader = consistent_reader()
    assert main(args, reader.client) == 1
    assert not reader.fake.calls
    assert ENTERPRISE not in capsys.readouterr().err


async def test_preview_needs_capacity_to_publish_after_verified_creation() -> None:
    case = await scenario()
    unread = await preview(case.plan.intent, case.baseline, case.reader)
    assert unread.exit_code == 4
    assert unread.plan is None
    assert "unknown_group_limit" in render_preview(unread)
    settings = _settings(*group_limits(case))
    result = await preview(
        case.plan.intent, case.baseline, case.reader, settings=settings
    )
    assert result.exit_code == 0
    assert result.plan is not None
    assert result.plan.dag.nodes[2].deps == (1,)
    assert "publish_firewall" in render_preview(result)
    assert "logical_id" in render_preview(result)
    assert "source " in render_preview(result)
    assert "Profile/consumer" in render_preview(result)
    assert "local rules before" in render_preview(result)
    assert not writes(case.reader.fake)


async def test_history_free_preview_refuses_explicit_and_implicit_removals() -> None:
    case = await scenario()
    group = case.baseline.bindings[0]
    assert EMPTY.target
    selector = Selection(
        group.entity.key,
        Selector(name=group.external.resolver_identity.name),
        EMPTY.target.origin,
    )
    intent = replace(EMPTY, target=replace(EMPTY.target, inventory=(selector,)))
    for predicate in (Excludes(PREFIX), ExactMembers((PREFIX,))):
        result = await preview(
            replace(intent, claims=(claim_for(ADDRESSES, predicate),)),
            Baseline(TENANT, 0),
            case.reader,
        )
        assert result.exit_code == 3
        assert result.plan is None
    assert not writes(case.reader.fake)


async def test_preview_evaluates_a_noop_and_refuses_unsupported_work() -> None:
    reader = consistent_reader()
    base = Baseline(TENANT, 0)
    result = await preview(EMPTY, base, reader)
    assert result.exit_code == 0
    assert result.plan is not None
    assert not result.plan.dag.nodes
    refused = await preview(create_group(), base, reader)
    assert refused.exit_code == 3
    assert refused.plan is None
    assert "unsupported_transition" in render_preview(refused)
    reader.capabilities = replace(CAPS, visible=frozenset())
    held = await preview(create_group(), base, reader)
    assert held.exit_code == 4
    assert held.plan is None
    assert not writes(reader.fake)


async def test_repeated_read_request_stops_with_the_missing_coverage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reader = consistent_reader()
    requested = replace(inventory_needs(TENANT)[0], names=frozenset({"selected"}))

    def require_more(
        _intent: Intent,
        _base: Baseline,
        _graph: Graph,
        _current: EvidenceSet,
    ) -> Blocked:
        return Blocked("need_observation", (), missing=(requested,))

    monkeypatch.setattr(inspection, "plan_review", require_more)
    result = await preview(EMPTY, Baseline(TENANT, 0), reader)
    assert result.exit_code == 4
    assert result.missing == (requested,)
    assert reader.fake.count("enterprise/getEnterprise") == 2
    assert not writes(reader.fake)


def test_preview_refuses_another_connection_before_inventory(tmp_path: Path) -> None:
    reader = consistent_reader()
    args = _arguments(tmp_path)
    settings = _settings().model_copy(
        update={"tenant": replace(TENANT, connection_key="other")}
    )
    Path(args[-1]).write_text(settings.model_dump_json())
    assert main(args, reader.client) == 3
    assert not reader.fake.calls


async def test_known_capacity_failure_is_invalid() -> None:
    case = await scenario()
    settings = _settings(
        *(item.model_copy(update={"limit": 1}) for item in group_limits(case))
    )
    result = await preview(
        case.plan.intent, case.baseline, case.reader, settings=settings
    )
    assert "group_budget" in result.diagnostics
    assert result.exit_code == 1


async def test_existing_edit_uses_the_trusted_exclusive_window() -> None:
    case = await scenario()
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),))
    refused = await preview(intent, case.baseline, case.reader, settings=_settings())
    assert "blocked_by_policy" in refused.diagnostics
    assert refused.exit_code == 3
    assert refused.plan is None
    guarded = _settings().model_copy(update={"exclusive_window": WINDOW})
    result = await preview(intent, case.baseline, case.reader, settings=guarded)
    assert result.plan is not None
    assert not result.diagnostics
    assert not writes(case.reader.fake)


def test_preview_refuses_a_verified_tenant_mismatch(tmp_path: Path) -> None:
    args = _arguments(tmp_path)
    settings = _settings().model_copy(
        update={"tenant": replace(TENANT, enterprise_id=12)}
    )
    Path(args[-1]).write_text(settings.model_dump_json())
    reader = consistent_reader()
    assert main(args, reader.client) == 3
    assert reader.fake.count("enterprise/getEnterprise") == 1
    assert reader.fake.count("configuration/getConfiguration") == 0


def test_preview_opens_only_a_metered_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_credentials() -> tuple[str, str]:
        raise VcoCredentialsError("unavailable")

    monkeypatch.setattr(cli, "get_vco_credentials", no_credentials)
    reader = consistent_reader()
    monkeypatch.setattr(
        publication, "get_vco_credentials", lambda _: (TENANT.connection_key, TOKEN)
    )
    monkeypatch.setattr(
        publication, "_new_transport", lambda: make_transport(reader.answer)
    )
    args = _arguments(tmp_path)
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    monkeypatch.setattr(publication, "_RUNTIME", runtime)

    def sources() -> set[Path]:
        return {p for p in tmp_path.rglob("*") if not p.is_relative_to(runtime)}

    files = sources()
    assert main(args) == 0
    assert not writes(reader.fake)
    assert reader.fake.count("enterprise/getEnterprise") == 1
    assert sources() == files
    copied = tmp_path / "other.json"
    copied.write_bytes(Path(args[-1]).read_bytes())
    reader.fake.fail_next("enterprise/getEnterprise")
    assert main([*args[:-1], str(copied)]) == 4
    calls = len(reader.fake.calls)
    (accounting,) = runtime.rglob("requests.sqlite")
    with closing(sqlite3.connect(accounting)) as db:
        assert db.execute("SELECT count(*) FROM calls").fetchone()[0] == calls
        assert not db.execute(
            "SELECT name FROM sqlite_master WHERE name='tenants'"
        ).fetchone()
    reader.fake.fail_next("enterprise/getEnterprise")
    assert (
        commands.main(
            ["plan", args[1], "--contract", args[-1], "--ledger", str(tmp_path / "db")]
        )
        != 0
    )
    assert len(reader.fake.calls) > calls
    with closing(sqlite3.connect(accounting)) as db:
        assert db.execute("SELECT count(*) FROM calls").fetchone()[0] == len(
            reader.fake.calls
        )
    before = len(reader.fake.calls)
    monkeypatch.setattr(publication, "_RUNTIME", tmp_path / "absent")
    assert main(args) == 4
    assert len(reader.fake.calls) == before
