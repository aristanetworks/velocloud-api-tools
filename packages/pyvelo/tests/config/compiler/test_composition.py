from hashlib import sha256
from pathlib import Path, PurePosixPath

import pytest
from pyvelo.config.compiler.claims import Equals, Excludes, Missing
from pyvelo.config.compiler.compose import Intent, compose
from pyvelo.config.compiler.features.inputs import Part, parse_part
from pyvelo.config.compiler.keys import Key, Member
from pyvelo.config.compiler.source import Manifest, read_manifest

_TARGET = """version: 2
kind: Target
key: workspace
spec:
  connection: local
  enterprise: "<selector>"
  inventory:
    Profile: {shops: {name: "<selector>"}}
    Segment: {global: {name: "<selector>"}}
"""
_GROUP = """version: 2
kind: AddressGroup
key: quarantine
"""
_RULE = """items:
  isolate:
    name: Isolate
    match: {family: ipv4, destination: {address_group: quarantine}}
    action: drop
position: {isolate: first}"""


def _profile(part: str, outbound: str) -> str:
    rows = "\n".join("          " + line for line in outbound.splitlines())
    return f"""version: 2
kind: Profile
key: shops
part: {part}
spec:
  segments:
    global:
      firewall:
        outbound:
{rows}
"""


def _bundle(root: Path, *files: str) -> tuple[tuple[Part, ...], Manifest]:
    root.mkdir(exist_ok=True)
    expected: dict[PurePosixPath, str] = {}
    for index, text in enumerate(files):
        path = PurePosixPath(f"{index}.yaml")
        raw = text.encode()
        (root / path).write_bytes(raw)
        expected[path] = sha256(raw).hexdigest()
    manifest = read_manifest(root, expected)
    return tuple(map(parse_part, manifest.documents)), manifest


def _intent(root: Path, *files: str) -> Intent:
    return compose(*_bundle(root, _TARGET, *files))


def test_forward_reference_survives_file_and_part_order(tmp_path: Path) -> None:
    parts, manifest = _bundle(
        tmp_path,
        _profile("security", _RULE),
        _TARGET,
        _GROUP
        + "ensure: present\n"
        + "spec: {name: Quarantine, addresses: {exact: [203.0.113.0/24]}}",
    )
    intent = compose(parts, manifest)
    assert intent == compose(tuple(reversed(parts)), manifest)
    assert intent.issues == ()
    assert intent.manifest_digest == manifest.digest
    assert intent.target is not None
    assert intent.target.key == "workspace"
    assert {entry.key for entry in intent.target.inventory} == {
        Key("Profile", "shops"),
        Key("Segment", "global"),
    }
    assert {life.key.kind: life.ensure for life in intent.lifecycle} == {
        "Profile": "existing",
        "AddressGroup": "present",
    }
    assert Equals(Key("AddressGroup", "quarantine")) in {
        c.predicate for c in intent.claims
    }


def test_two_contributors_release_independently_without_deletion(
    tmp_path: Path,
) -> None:
    name = "spec: {name: Quarantine}"
    one, two = _GROUP + name, _GROUP + "part: second\n" + name
    both = _intent(tmp_path / "both", one, two)
    assert not both.issues
    (equal,) = both.claims
    assert [(o.part, o.file.name, o.line) for o in equal.origins] == [
        ("main", "1.yaml", 4),
        ("second", "2.yaml", 5),
    ]
    remaining = _intent(tmp_path / "remaining", two)
    assert [c.predicate for c in remaining.claims] == [Equals("Quarantine")]
    released = _intent(tmp_path / "released")
    assert released.claims == ()
    assert released.lifecycle == ()


def test_removing_prefix_contributor_keeps_reference_and_never_requests_removal(
    tmp_path: Path,
) -> None:
    group = _GROUP + "ensure: present\nspec: {name: Quarantine}"
    prefix = _GROUP + "part: networks\nspec: {addresses: {exact: [203.0.113.0/24]}}"
    parts = (_profile("security", _RULE), group)
    before = _intent(tmp_path / "before", *parts, prefix)
    after = _intent(tmp_path / "after", *parts)
    assert not before.issues
    assert not after.issues
    assert len(before.claims) == len(after.claims) + 1
    assert all(not isinstance(c.predicate, Missing | Excludes) for c in after.claims)


def test_disagreement_reports_every_contributor_in_source_order(tmp_path: Path) -> None:
    parts, manifest = _bundle(
        tmp_path,
        _TARGET,
        _GROUP + "spec: {name: A}",
        _GROUP + "part: other\nspec: {name: B}",
    )
    conflict = compose(tuple(reversed(parts)), manifest)
    (issue,) = conflict.issues
    assert issue.code == "disagreement"
    assert [o.part for o in issue.origins] == ["main", "other"]
    assert issue.blocking
    assert conflict == compose(parts, manifest)


@pytest.mark.parametrize(
    ("left", "right", "code"),
    [
        ("", "", "duplicate_part"),
        ("ensure: present", "part: other\nensure: present", "lifecycle_conflict"),
        ("ensure: absent", "part: other\nspec: {name: Value}", "lifecycle_conflict"),
        (
            "authority: complete",
            "part: other\nauthority: complete",
            "authority_conflict",
        ),
        (
            "spec: {domains: {include: [a.example]}}",
            "part: other\nspec: {domains: {exclude: [a.example]}}",
            "disagreement",
        ),
        (
            "spec: {domains: {exact: []}}",
            "part: other\nspec: {domains: {include: [a.example]}}",
            "disagreement",
        ),
    ],
)
def test_invalid_contributions_keep_both_origins(
    tmp_path: Path, left: str, right: str, code: str
) -> None:
    intent = _intent(tmp_path, _GROUP + left, _GROUP + right)
    assert intent.issues[0].code == code
    assert len(intent.issues[0].origins) == 2


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("items: {a: {ensure: absent}}", "items: {a: {action: allow}}"),
        ("items: {a: {ensure: absent}}", "position: {b: {before: a}}"),
        ("position: {a: first}", "position: {b: first}"),
        ("position: {a: first}", "position: {b: {before: a}}"),
        ("position: {a: {before: b}}", "position: {b: {before: c}, c: {before: a}}"),
        ("exact: [{key: b}, {key: a}]", "position: {a: first}"),
        ("exact: [{key: a}]", "items: {b: {action: allow}}"),
        ("exact: [{key: a}]", "exact: [{key: b}]"),
    ],
)
def test_rule_conflicts_are_scoped_and_attributed(
    tmp_path: Path, left: str, right: str
) -> None:
    intent = _intent(tmp_path, _profile("one", left), _profile("two", right))
    assert {o.part for o in intent.issues[0].origins} == {"one", "two"}


def test_compatible_exact_and_partial_claims_can_coexist(tmp_path: Path) -> None:
    intent = _intent(
        tmp_path,
        _profile("a", "exact: [{key: a}, {key: b}]"),
        _profile("b", "items: {a: {action: drop}}\nposition: {b: {after: a}}"),
    )
    assert not intent.issues
    assert Equals("drop") in {c.predicate for c in intent.claims}


def test_reference_requires_a_nonretiring_target(tmp_path: Path) -> None:
    rule = _profile("security", _RULE)
    missing = _intent(tmp_path / "missing", rule)
    assert missing.issues[0].code == "missing_target"
    retiring = _intent(tmp_path / "retiring", rule, _GROUP + "ensure: absent")
    assert retiring.issues[0].code == "missing_target"
    assert len(retiring.issues[0].origins) == 2
    inventory = _TARGET + '    AddressGroup: {quarantine: {name: "<selector>"}}'
    selected = compose(*_bundle(tmp_path / "selected", rule, inventory))
    assert not selected.issues
    assert all(life.key.kind != "AddressGroup" for life in selected.lifecycle)


def test_only_one_complete_workspace_can_be_composed(tmp_path: Path) -> None:
    parts, manifest = _bundle(tmp_path, _TARGET, _GROUP)
    for subset in (parts[:1], parts[1:]):
        rejected = compose(subset, manifest)
        assert rejected.issues[0].code == "manifest_mismatch"
        assert rejected.claims == ()
    for index, files in enumerate([(_GROUP,), (_TARGET, _TARGET)]):
        rejected = compose(*_bundle(tmp_path / str(index), *files))
        assert rejected.issues[0].code == "target_count"


def test_retirement_cannot_borrow_a_different_manifest_revision(tmp_path: Path) -> None:
    (target, existing), manifest = _bundle(
        tmp_path / "current", _TARGET, _GROUP + "ensure: existing"
    )
    (_, retirement), _ = _bundle(tmp_path / "other", _TARGET, _GROUP + "ensure: absent")
    substituted = Part(retirement.header, existing.source)
    result = compose((target, substituted), manifest)
    assert result.claims == ()
    assert result.issues[0].code == "manifest_mismatch"


def test_negative_rule_still_requires_a_known_segment(tmp_path: Path) -> None:
    rule = _profile("delete", "items: {old: {ensure: absent}}").replace(
        "global:", "unknown:"
    )
    result = _intent(tmp_path, rule)
    assert result.issues[0].code == "missing_target"
    assert [c.predicate for c in result.claims] == [Excludes(Member("old"))]


def test_order_conflict_includes_the_member_that_makes_placement_impossible(
    tmp_path: Path,
) -> None:
    result = _intent(
        tmp_path,
        _profile("one", "position: {a: first}"),
        _profile("two", "position: {a: last}"),
        _profile("three", "items: {b: {action: drop}}"),
    )
    assert {o.part for o in result.issues[0].origins} == {"one", "two", "three"}


def test_empty_exact_list_never_adds_a_segment(tmp_path: Path) -> None:
    result = _intent(tmp_path, _profile("clear", "exact: []"))
    assert len(result.claims) == 1


def test_manifest_owns_coordinates_when_an_explicit_default_compares_equal(
    tmp_path: Path,
) -> None:
    (target, implicit), manifest = _bundle(tmp_path / "implicit", _TARGET, _GROUP)
    (_, explicit), _ = _bundle(tmp_path / "explicit", _TARGET, _GROUP + "part: main")
    paired = Part(explicit.header, implicit.source)
    assert compose((target, paired), manifest) == compose((target, implicit), manifest)


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("position: {a: first}", "position: {b: first}"),
        ("position: {a: {before: b}}", "position: {b: {before: a}}"),
        ("items: {a: {ensure: absent}}", "position: {b: {before: a}}"),
        ("exact: [{key: a}, {key: b}, {key: c}]", "position: {b: first}"),
    ],
)
def test_placement_conflict_names_only_the_involved_parts(
    tmp_path: Path, first: str, second: str
) -> None:
    result = _intent(
        tmp_path,
        _profile("one", first),
        _profile("two", second),
        _profile("unrelated", "position: {c: last}"),
    )
    assert {o.part for o in result.issues[0].origins} == {"one", "two"}
