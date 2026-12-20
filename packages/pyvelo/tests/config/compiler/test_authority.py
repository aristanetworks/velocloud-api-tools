from hashlib import sha256
from ipaddress import IPv4Network
from pathlib import PurePosixPath

import pytest
from pyvelo.config.compiler.authority import expand_authority
from pyvelo.config.compiler.claims import Equals, ExactMembers, Precedes
from pyvelo.config.compiler.compose import Intent, compose
from pyvelo.config.compiler.features.inputs import parse_part
from pyvelo.config.compiler.keys import Facet, Field, Member
from pyvelo.config.compiler.source import Manifest, SourceFile, parse_source


def _compile(*resources: str, revision: int = 2) -> Intent:
    text = """version: 2
kind: Target
key: workspace
spec:
  connection: local
  enterprise: "<selector>"
  inventory:
    Segment: {global: {name: "<selector>"}}
"""
    text += "".join("---\nversion: 2\n" + body + "\n" for body in resources)
    path = PurePosixPath("rules.yaml")
    docs = parse_source(path, text)
    manifest = Manifest((SourceFile(path, sha256(text.encode()).hexdigest(), docs),))
    intent = compose(tuple(map(parse_part, docs)), manifest)
    assert intent.issues == ()
    return expand_authority(intent, revision)


_GROUP = "kind: AddressGroup\nkey: quarantine\n"
_COMPLETE = _GROUP + "authority: complete\n"
_PROFILE = "kind: Profile\nkey: shops\n"
_RULES = (
    _PROFILE + "spec:\n  segments:\n    global:\n      firewall:\n        outbound:\n"
)


def test_omission_and_empty_exact_have_different_ownership() -> None:
    assert _compile(_GROUP + "spec: {}").claims == ()
    assert _compile(_RULES + "          items: {}").claims == ()
    for body in (
        _GROUP + "spec: {domains: {exact: []}}",
        _RULES + "          exact: []",
    ):
        (claim,) = _compile(body).claims
        assert claim.predicate == ExactMembers(())
        assert claim.address.facet == Facet.MEMBER


def test_exact_owns_order_while_member_fields_remain_partial() -> None:
    intent = _compile(
        _RULES + "          exact: [{key: b}, {key: a, action: drop}, {key: c}]"
    )
    assert not intent.issues
    b, a, c = Member("b"), Member("a"), Member("c")
    assert [c.predicate for c in intent.claims if c.address.facet == Facet.ORDER] == [
        Precedes(b, a),
        Precedes(a, c),
    ]
    assert ExactMembers((b, a, c)) in {c.predicate for c in intent.claims}
    values = [c for c in intent.claims if isinstance(c.predicate, Equals)]
    assert [(claim.address.path[-2:], claim.predicate) for claim in values] == [
        ((a, Field("action")), Equals("drop"))
    ]
    assert expand_authority(intent, 2) == intent


def test_complete_group_covers_the_union_of_all_parts() -> None:
    intent = _compile(
        _COMPLETE + "spec: {name: Quarantine}",
        _GROUP
        + """part: entries
spec:
  addresses: {exact: [203.0.113.0/24]}
  domains: {exact: [a.example]}""",
    )
    assert intent.issues == ()
    assert {c.address.path: c.predicate for c in intent.claims} == {
        (Field("name"),): Equals("Quarantine"),
        (Field("addresses"),): ExactMembers((IPv4Network("203.0.113.0/24"),)),
        (Field("domains"),): ExactMembers(("a.example",)),
    }
    assert {c.origins[0].part for c in intent.claims} == {"main", "entries"}


def test_only_declared_empty_defaults_are_expanded() -> None:
    intent = _compile(
        _COMPLETE + "spec: {name: Quarantine, domains: {exact: [a.example]}}"
    )
    assert intent.issues == ()
    (default,) = [c for c in intent.claims if c.address.path == (Field("addresses"),)]
    assert default.predicate == ExactMembers(())
    assert default.origins[0].source_path == ("authority",)
    assert expand_authority(intent, 2) == intent


@pytest.mark.parametrize(
    "body",
    [
        _PROFILE + "authority: complete\nspec: {}",
        "kind: Edge\nkey: east\nauthority: complete",
        _COMPLETE + "spec: {domains: {exact: [a.example]}}",
        _COMPLETE + "spec: {name: Quarantine}",
        _COMPLETE + "spec: {name: Quarantine, domains: {include: [a.example]}}",
    ],
)
def test_unsupported_or_incomplete_authority_never_invents_values(body: str) -> None:
    intent = _compile(body)
    assert intent.issues[0].code == "incomplete_authority"
    assert intent.issues[0].blocking
    assert not any(c.predicate == ExactMembers(()) for c in intent.claims)


def test_schema_change_cannot_widen_an_existing_grant() -> None:
    intent = _compile(
        _COMPLETE + "spec: {name: Quarantine, domains: {exact: [a.example]}}",
        revision=3,
    )
    assert intent.issues[0].code == "incomplete_authority"
    assert all(c.address.path != (Field("addresses"),) for c in intent.claims)
