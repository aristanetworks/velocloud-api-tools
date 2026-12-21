from ipaddress import IPv4Network
from pathlib import PurePosixPath

import pytest
from pydantic import MISSING, create_model
from pyvelo.config.compiler.claims import (
    Claim,
    Contains,
    Equals,
    ExactMembers,
    Excludes,
    First,
    Missing,
    Precedes,
    expand,
)
from pyvelo.config.compiler.features.inputs import (
    EdgePart,
    Group,
    GroupPart,
    Part,
)
from pyvelo.config.compiler.keys import Address, Facet, Field, Key, Member
from pyvelo.config.compiler.registry import editor_schema, parse_part
from pyvelo.config.compiler.source import parse_source
from pyvelo.config.problems import DocumentError


def _part(body: str) -> Part:
    return parse_part(
        parse_source(PurePosixPath("input.yaml"), "version: 2\n" + body)[0]
    )


def test_inventory_is_reference_only() -> None:
    part = _part("""kind: Target
key: workspace
spec:
  connection: local
  enterprise: "<selector>"
  inventory:
    Profile: {shops: {name: "<selector>"}}
    Segment: {global: {name: "<selector>"}}
""")
    assert expand(part) == ()


def test_group_preserves_omission_and_normalizes_explicit_sets() -> None:
    part = _part("""kind: AddressGroup
key: quarantine
ensure: present
spec:
  addresses: {exact: [203.0.113.0/24]}
  domains: {include: [a.example], exclude: [b.example]}
""")
    assert isinstance(part.header, GroupPart)
    assert part.header.spec.name is MISSING
    assert [claim.predicate for claim in expand(part)] == [
        Equals(value=True),
        ExactMembers((IPv4Network("203.0.113.0/24"),)),
        Contains("a.example"),
        Excludes("b.example"),
    ]


def test_clearing_one_local_value_never_claims_its_ancestors() -> None:
    edge = "kind: Edge\nkey: east\npart: retirement\nspec:\n  vlans: "
    assert expand(_part(edge + "{}")) == ()
    claims = expand(_part(edge + "{staff: {address: {state: clear}}}"))
    assert len(claims) == 1
    assert claims[0].predicate == Missing()
    assert claims[0].address.path == (Field("vlans"), Member("staff"), Field("address"))
    assert claims[0].origins[0].part == "retirement"
    assert claims[0].origins[0].source_path == (
        "spec",
        "vlans",
        "staff",
        "address",
        "state",
    )
    assert (
        len(
            expand(
                _part(edge + "{staff: {address: {state: clear}, pool: {state: clear}}}")
            )
        )
        == 2
    )


_PROFILE = """kind: Profile
key: shops
part: security
spec:
  segments:
    global:
      firewall:
        outbound:
"""


def test_position_and_target_are_independent_of_rule_fields() -> None:
    claims = expand(
        _part(
            _PROFILE
            + """          items:
            isolate:
              name: Isolate
              match:
                family: ipv4
                destination: {address_group: quarantine}
              action: drop
          position:
            isolate: first
"""
        )
    )
    assert [c.predicate for c in claims] == [
        Contains(Key("Segment", "global")),
        Contains(Member("isolate")),
        Equals("Isolate"),
        Equals("drop"),
        Equals("ipv4"),
        Equals(Key("AddressGroup", "quarantine")),
        First(Member("isolate")),
    ]
    (target,) = [c for c in claims if c.address.facet == Facet.REFERENCE]
    assert target.address.path[-3:] == (
        Field("match"),
        Field("destination"),
        Field("address_group"),
    )
    assert target.origins[0].line == 15
    assert target.origins[0].source_path[-1] == "address_group"


def test_partial_order_and_negative_rule_membership_are_independent() -> None:
    deleted = expand(_part(_PROFILE + "          items: {old: {ensure: absent}}"))
    assert [c.predicate for c in deleted] == [Excludes(Member("old"))]
    placed = expand(_part(_PROFILE + "          position: {b: {after: a}}"))
    assert Precedes(Member("a"), Member("b")) in {c.predicate for c in placed}


@pytest.mark.parametrize(
    "body",
    [
        "kind: Profile\nkey: Shops\nspec: {}",
        "kind: Profile\nkey: shops\nspec: {vlans: {staff: {vlan_id: 120}}}",
        "kind: Profile\nkey: shops\nspec: {segments: {global: {vpn: {mode: enabled}}}}",
        "kind: Edge\nkey: east\nspec: {vlans: {staff: {address: 192.0.2.1/24}}}",
        "kind: Edge\nkey: east\nspec: {vlans: {staff: {address: null}}}",
        "kind: Edge\nkey: east\nspec: {vlans: {staff: {pool: {state: inherit}}}}",
        "kind: Target\nkey: lab\nensure: present\nspec: {connection: x, enterprise: y}",
        "kind: AddressGroup\nkey: g\nspec: {addresses: {exact: ['2001:db8::/32']}}",
        (
            "kind: AddressGroup\nkey: g\n"
            "spec: {domains: {include: [a.example], exclude: [A.example]}}"
        ),
        "kind: AddressGroup\nkey: g\nspec: {addresses: {exact: [], include: []}}",
        "kind: AddressGroup\nkey: g\nensure: absent\nspec: {name: Value}",
        _PROFILE + "          items: {exact: {action: drop}}",
        _PROFILE + "          items: {a: {action: reject}}",
        _PROFILE + "          items: {a: {match: {family: ipv6}}}",
        _PROFILE
        + "          items: {a: {match: {destination: {prefix: 192.0.2.0/24}}}}",
        _PROFILE + "          items: {a: {ensure: absent, action: drop}}",
        _PROFILE + "          exact: [{key: a}, {key: a}]",
        _PROFILE + "          exact: []\n          items: {}",
        _PROFILE + "          position: {a: {before: b, after: c}}",
    ],
)
def test_unmodeled_or_conflicting_inputs_are_refused(body: str) -> None:
    with pytest.raises(DocumentError):
        _part(body)


@pytest.mark.parametrize(
    "header", ["", "version: 1\n", "version: 2.0\n", 'version: "2"\n']
)
def test_explicit_integer_version_is_required(header: str) -> None:
    (doc,) = parse_source(
        PurePosixPath("g.yaml"), header + "kind: AddressGroup\nkey: g\nspec: {}"
    )
    with pytest.raises(DocumentError):
        parse_part(doc)


def test_editor_requires_a_version_and_forbids_unsupported_fields() -> None:
    schema = editor_schema("Profile")
    assert isinstance(schema, dict)
    required = schema["required"]
    assert isinstance(required, list)
    assert "version" in required
    assert schema["additionalProperties"] is False


def test_explicit_python_unset_does_not_authorize_a_clear() -> None:
    part = _part("kind: Edge\nkey: east\nspec: {vlans: {staff: {}}}")
    header = EdgePart.model_validate(
        {
            "version": 2,
            "kind": "Edge",
            "key": "east",
            "spec": {"vlans": {"staff": {"address": MISSING}}},
        }
    )
    assert expand(Part(header, part.source)) == ()


def test_invalid_nested_rule_identifies_the_authored_field() -> None:
    with pytest.raises(DocumentError) as caught:
        _part(
            _PROFILE
            + "          items:\n            deny:\n              action: reject"
        )
    assert any(
        "line 12, column 15" in problem.location for problem in caught.value.problems
    )


def test_an_unset_authority_is_omitted_on_retirement() -> None:
    header = GroupPart(
        kind="AddressGroup", version=2, key="g", ensure="absent", authority=MISSING
    )
    assert header == _part("kind: AddressGroup\nkey: g\nensure: absent").header


def test_added_scalar_claims_only_the_value_authored_in_this_part() -> None:
    class ExtendedGroup(Group):
        enabled: bool = True

    (doc,) = parse_source(
        PurePosixPath("g.yaml"),
        """version: 2
kind: AddressGroup
key: g
spec: {enabled: false, domains: {exact: []}}
""",
    )
    spec = ExtendedGroup.model_validate(doc.data["spec"])
    header = GroupPart(kind="AddressGroup", version=2, key="g", spec=spec)
    claims = expand(Part(header, doc))
    group = Key("AddressGroup", "g")
    assert set(claims) == {
        Claim(
            Address(group, (Field("enabled"),), Facet.VALUE),
            Equals(value=False),
            (doc.origin(("spec", "enabled")),),
        ),
        Claim(
            Address(group, (Field("domains"),), Facet.MEMBER),
            ExactMembers(()),
            (doc.origin(("spec", "domains", "exact")),),
        ),
    }
    omitted = header.model_copy(update={"spec": ExtendedGroup()})
    assert expand(Part(omitted, doc)) == ()


def test_keyed_extension_rejects_noncontributing_members() -> None:
    class ExtendedGroup(Group):
        enabled: dict[str, str]

    (doc,) = parse_source(
        PurePosixPath("g.yaml"),
        "version: 2\nkind: AddressGroup\nkey: g\nspec: {enabled: {item: value}}",
    )
    spec = ExtendedGroup.model_validate(doc.data["spec"])
    header = GroupPart(kind="AddressGroup", version=2, key="g", spec=spec)
    with pytest.raises(TypeError, match="enabled"):
        expand(Part(header, doc))


def test_schema_extension_requires_a_known_semantic_field() -> None:
    with pytest.raises(ValueError, match="unknown_setting"):
        create_model("InvalidGroup", __base__=Group, unknown_setting=bool)


def test_exact_rule_values_cite_the_authored_index_and_address_the_member() -> None:
    part = _part(_PROFILE + "          exact: [{key: b}, {key: a, action: drop}]")
    segment, membership, action = expand(part)
    assert segment.predicate == Contains(Key("Segment", "global"))
    assert membership.predicate == ExactMembers((Member("b"), Member("a")))
    assert action.predicate == Equals("drop")
    assert action.address.path == (
        *membership.address.path,
        Member("a"),
        Field("action"),
    )
    assert action.origins == (
        part.source.origin(
            ("spec", "segments", "global", "firewall", "outbound", "exact", 1, "action")
        ),
    )
