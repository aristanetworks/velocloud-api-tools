import json
from dataclasses import replace
from hashlib import sha256
from pathlib import Path

import compiler_compare
import pytest
from compiler_compare import ComparisonCase, Revision, compare_runs
from compiler_examples import PREFIX
from compiler_publication import CAPS
from compiler_readings import TENANT, consistent_reader
from execute_helpers import U1, record_all
from fake_vco import UPDATE, FakeVco
from fake_vco_groups import INSERT_GROUP
from fake_vco_renames import UPDATE_GROUP
from lab_vco import ENTERPRISE
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.compiler.source import read_workspace
from pyvelo.config.load import Documents
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import FirewallMatch, FirewallRule, GroupRef
from pyvelo.config.state import Building
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.state_rename import JOURNAL
from pyvelo.core.json import Json
from schedule_documents import DOCS, GROUP_ONLY, with_profile
from schedule_helpers import GROUP, SPOKE


def _digest_tree(root: Path) -> dict[Path, str]:
    return {
        path.relative_to(root): sha256(path.read_bytes()).hexdigest()
        for path in root.rglob("*")
        if path.is_file()
    }


def _pair(
    directory: Path,
    documents: Documents = GROUP_ONLY,
    *,
    group: bool = True,
    different: bool = False,
    rule: bool = False,
) -> Revision:
    directory.mkdir()
    text = f"""version: 2
kind: Target
key: test
spec:
  connection: {TENANT.connection_key}
  enterprise: {json.dumps(ENTERPRISE)}
"""
    if rule:
        text += f"""  inventory:
    Profile:
      consumer: {{name: {json.dumps(SPOKE.name)}}}
    Segment:
      global: {{name: {json.dumps(GLOBAL_SEGMENT)}}}
"""
    if group:
        original = GROUP_ONLY.address_groups[GROUP.name]
        entries = (PREFIX,) if different else original.prefixes
        name = "Additional" if rule else original.name
        text += f"""---
version: 2
kind: AddressGroup
key: additional
ensure: present
spec:
  name: {json.dumps(name)}
  addresses: {{exact: {json.dumps(list(map(str, entries)))}}}
  domains: {{exact: []}}
"""
    if rule:
        text += """---
version: 2
kind: Profile
key: consumer
spec:
  segments:
    global:
      firewall:
        outbound:
          items:
            added:
              name: Additional rule
              action: drop
              match: {family: ipv4, destination: {address_group: additional}}
          position: {added: first}
"""
    (directory / "source.yaml").write_text(text)
    return Revision(documents, read_workspace(directory))


def _with_rule() -> Documents:
    profile = U1.profiles[SPOKE.name]
    segment = profile.segments[GLOBAL_SEGMENT]
    extra = GROUP_ONLY.address_groups[GROUP.name].model_copy(
        update={"name": "Additional"}
    )
    rule = FirewallRule(
        name="Additional rule",
        action="deny",
        match=FirewallMatch(destination=GroupRef(address_group=extra.name)),
    )
    changed = segment.model_copy(update={"firewall": (rule, *segment.firewall)})
    consumer = profile.model_copy(
        update={"segments": {**profile.segments, GLOBAL_SEGMENT: changed}}
    )
    return replace(
        with_profile(U1, consumer),
        address_groups={**U1.address_groups, extra.name: extra},
    )


@pytest.fixture
def state(tmp_path: Path) -> Path:
    root = tmp_path / "original"
    target = root / DOCS.target.name
    target.mkdir(parents=True)
    (target / ".tmp-interrupted").write_bytes(b"incomplete")
    return root


async def test_compare_runs_keeps_original_state_and_verifies_a_stable_repeat(
    tmp_path: Path,
    state: Path,
) -> None:
    original = _digest_tree(state)
    case = ComparisonCase(_pair(tmp_path / "v2"))
    identical = await compare_runs(case, state)
    assert _digest_tree(state) == original
    assert identical.status == "equivalent"
    assert identical.unexplained == ()
    assert identical.legacy
    assert identical.compiler
    for run in (identical.legacy, identical.compiler):
        assert run.sends == (INSERT_GROUP,)
        assert run.preserved
        assert run.verified == 1
        assert not run.residue
    assert GROUP.name not in repr(identical)


async def test_an_interrupted_rename_never_reaches_the_store(
    tmp_path: Path,
    state: Path,
) -> None:
    (state / DOCS.target.name / JOURNAL).write_bytes(b"incomplete")
    original = _digest_tree(state)
    interrupted = await compare_runs(ComparisonCase(_pair(tmp_path / "v2")), state)
    assert interrupted.status == "unresolved_rename"
    assert interrupted.legacy is None
    assert interrupted.compiler is None
    assert _digest_tree(state) == original


async def test_replay_refuses_a_link_before_copying_state(
    tmp_path: Path, state: Path
) -> None:
    (state / "link").symlink_to(tmp_path, target_is_directory=True)
    result = await compare_runs(ComparisonCase(_pair(tmp_path / "v2")), state)
    assert result.status == "unsafe_source"
    assert result.legacy is None


async def test_different_authorized_values_are_unexplained_even_with_equal_call_counts(
    tmp_path: Path,
    state: Path,
) -> None:
    case = ComparisonCase(_pair(tmp_path / "v2", different=True))
    result = await compare_runs(case, state)
    assert result.status == "unexplained"
    assert "target_values" in result.unexplained


async def test_omission_releases_only_after_a_verified_initial_run(
    tmp_path: Path,
    state: Path,
) -> None:
    omitted = _pair(tmp_path / "omitted", GROUP_ONLY.without([GROUP]), group=False)
    case = ComparisonCase(_pair(tmp_path / "initial"), followup=omitted)
    classified = await compare_runs(case, state)
    assert classified.expected == ("omission_releases",)
    assert classified.unexplained == ()
    assert classified.compiler is not None
    assert not classified.compiler.sends
    assert classified.compiler.releases > 0


async def test_lost_create_is_a_safety_hold_without_a_second_send(
    tmp_path: Path,
    state: Path,
) -> None:
    case = ComparisonCase(_pair(tmp_path / "v2"), lose_create=True)
    result = await compare_runs(case, state)
    assert result.expected == ("uncertain_create",)
    assert result.compiler is not None
    assert result.compiler.sends == (INSERT_GROUP,)
    assert result.compiler.residue
    assert result.compiler.held


async def test_full_build_counts_completion_and_keeps_unsupported_work_open(
    tmp_path: Path,
    state: Path,
) -> None:
    result = await compare_runs(ComparisonCase(_pair(tmp_path / "v2", DOCS)), state)
    assert result.status == "unsupported"
    assert result.legacy is not None
    assert len(result.legacy.sends) == 22
    assert result.legacy.sends.count(UPDATE) == 11
    assert result.legacy.completed == 22
    assert result.legacy.verified == 19
    assert not result.legacy.residue
    assert result.compiler is None


async def test_group_dependency_matches_but_the_firewall_address_family_differs(
    tmp_path: Path,
    state: Path,
) -> None:
    await record_all(consistent_reader().fake, U1, FolderStore(state, U1.target.name))
    original = _digest_tree(state)
    pair = _pair(tmp_path / "v2", _with_rule(), rule=True)
    result = await compare_runs(ComparisonCase(pair, existing=True), state)
    assert _digest_tree(state) == original
    assert result.status == "unexplained", result
    assert "rule_family" in result.unexplained
    assert "holds" in result.unexplained
    assert "completion" in result.unexplained
    assert "preservation" not in result.unexplained
    assert "dependencies" not in result.unexplained
    assert result.legacy is not None
    assert result.legacy.dependencies == ("group_before_firewall",)
    assert result.compiler is not None
    assert result.compiler.sends == (INSERT_GROUP, UPDATE)
    assert result.compiler.dependencies == ("group_before_firewall",)
    assert not result.compiler.residue


@pytest.mark.parametrize("omit", [False, True])
async def test_partial_release_is_never_a_matching_whole_group(
    tmp_path: Path,
    state: Path,
    *,
    omit: bool,
) -> None:
    initial = _pair(tmp_path / "first")
    directory = tmp_path / "next"
    docs = GROUP_ONLY.without([GROUP]) if omit else GROUP_ONLY
    _pair(directory, docs)
    path = directory / "source.yaml"
    path.write_text(path.read_text().replace("  domains: {exact: []}\n", ""))
    followup = Revision(docs, read_workspace(directory))
    result = await compare_runs(ComparisonCase(initial, followup), state)
    assert result.status == "unexplained"
    assert result.expected == ()
    assert "ownership" in result.unexplained


async def test_replay_rejects_invalid_recorded_resource_names(
    tmp_path: Path,
    state: Path,
) -> None:
    (state / DOCS.target.name / "ids.yaml").write_text(
        "AddressGroup invalid/child: 1\n"
    )
    original = _digest_tree(state)
    result = await compare_runs(ComparisonCase(_pair(tmp_path / "v2")), state)
    assert result.status == "unsafe_source"
    assert result.legacy is None
    assert _digest_tree(state) == original


async def test_a_different_target_blocks_the_comparison(
    tmp_path: Path, state: Path
) -> None:
    directory = tmp_path / "next"
    _pair(directory)
    path = directory / "source.yaml"
    path.write_text(path.read_text().replace(json.dumps(ENTERPRISE), '"other"'))
    other = Revision(GROUP_ONLY, read_workspace(directory))
    result = await compare_runs(ComparisonCase(_pair(tmp_path / "first"), other), state)
    assert result.status == "missing_evidence"
    assert result.compiler is None


async def test_joint_group_changes_compare_verified_effects_independently_of_sends(
    tmp_path: Path,
    state: Path,
) -> None:
    directory = tmp_path / "next"
    old = GROUP_ONLY.address_groups[GROUP.name]
    changed = old.model_copy(
        update={"prefixes": (PREFIX,), "domains": ("example.org",)}
    )
    docs = replace(GROUP_ONLY, address_groups={GROUP.name: changed})
    _pair(directory, docs, different=True)
    path = directory / "source.yaml"
    path.write_text(
        path.read_text().replace(
            "domains: {exact: []}", "domains: {exact: [example.org]}"
        )
    )
    followup = Revision(docs, read_workspace(directory))
    case = ComparisonCase(_pair(tmp_path / "first"), followup)
    result = await compare_runs(case, state)
    assert result.status == "equivalent", result
    assert result.legacy is not None
    assert result.legacy.sends == (UPDATE_GROUP,)
    assert result.legacy.verified == 2
    assert result.compiler is not None
    assert result.compiler.sends == (UPDATE_GROUP,)


async def test_unclaimed_firewall_settings_survive_rule_insertion(
    tmp_path: Path, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy = consistent_reader()
    store = legacy.fake.store
    await record_all(legacy.fake, U1, FolderStore(state, U1.target.name))

    def disturb(_params: dict[str, Json], _result: Json) -> None:
        for row in store.rows.values():
            config = store.configurations.get(row["configurationId"])
            if row["name"] == "firewall" and config and config["name"] == SPOKE.name:
                as_object(row["data"])["unclaimed"] = True

    legacy.fake.after[UPDATE] = disturb
    readers = iter((legacy, consistent_reader()))
    monkeypatch.setattr(compiler_compare, "consistent_reader", lambda: next(readers))
    pair = _pair(tmp_path / "v2", _with_rule(), rule=True)
    result = await compare_runs(ComparisonCase(pair, existing=True), state)
    assert "preservation" in result.unexplained
    assert result.legacy
    assert not result.legacy.preserved
    assert result.compiler
    assert result.compiler.preserved


@pytest.mark.parametrize("status", ["pending", "created", "building"])
async def test_unsettled_source_cannot_become_an_equivalent_create(
    tmp_path: Path, state: Path, status: str
) -> None:
    store = FolderStore(state, GROUP_ONLY.target.name)
    if status == "pending":
        store.set_pending(GROUP)
    elif status == "created":
        store.set_id(GROUP, 1)
    else:
        store.write_building(GROUP, Building({}))
    original = _digest_tree(state)
    result = await compare_runs(ComparisonCase(_pair(tmp_path / "v2")), state)
    assert _digest_tree(state) == original
    assert result.status == "missing_evidence"
    assert result.legacy is None
    assert result.compiler is None


async def test_verified_contents_cannot_replace_missing_ownership(
    tmp_path: Path, state: Path
) -> None:
    await record_all(consistent_reader().fake, U1, FolderStore(state, U1.target.name))
    pair = _pair(tmp_path / "v2", U1, group=False)
    result = await compare_runs(ComparisonCase(pair, existing=True), state)
    assert "ownership" in result.unexplained


async def test_group_update_keeps_unmanaged_fields(
    tmp_path: Path, state: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = FakeVco(release=CAPS.release)
    after = fake.after[UPDATE_GROUP]

    def disturb(_params: dict[str, Json], _result: Json) -> None:
        after(_params, _result)
        for row in fake.store.objects.values():
            if row.get("type") == "address_group":
                row["description"] = "changed"

    fake.after[UPDATE_GROUP] = disturb
    monkeypatch.setattr(compiler_compare, "FakeVco", lambda **_kwargs: fake)
    original = GROUP_ONLY.address_groups[GROUP.name]
    changed = original.model_copy(update={"prefixes": (PREFIX,)})
    docs = replace(GROUP_ONLY, address_groups={GROUP.name: changed})
    case = ComparisonCase(
        _pair(tmp_path / "first"), _pair(tmp_path / "next", docs, different=True)
    )
    result = await compare_runs(case, state)
    assert fake.count(UPDATE_GROUP) == 1
    assert "preservation" in result.unexplained
    assert result.legacy
    assert not result.legacy.preserved
