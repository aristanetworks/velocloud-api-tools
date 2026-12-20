from uuid import UUID

import pytest
from pyvelo.config.compiler.issues import EvidenceId, ProofId
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Field,
    Key,
    Layer,
    Member,
    Tenant,
    Variant,
    bind,
)
from pyvelo.config.compiler.values import (
    Absent,
    Inconsistent,
    Known,
    Unknown,
    same_value,
)
from pyvelo.core.identity import ProfileIdentity


@pytest.fixture
def tenant() -> Tenant:
    return Tenant("local", 7, UUID(int=1))


def test_tokens_keep_their_namespace() -> None:
    assert len({Field("name"), Member("name"), Variant("name"), 1, Member("1")}) == 5


def test_values_distinguish_types_at_every_depth() -> None:
    assert not same_value(left=False, right=0)
    assert not same_value(1, 1.0)
    assert not same_value((frozenset({(True,)}),), (frozenset({(1,)}),))
    assert same_value(frozenset({("a",), ("b",)}), frozenset({("b",), ("a",)}))
    assert not same_value(("a", "b"), ("b", "a"))
    assert len({Known(value=False), Known(0)}) == 2


def test_binding_keeps_generation_layer_and_owner(tenant: Tenant) -> None:
    key = Key("Edge", "east")
    address = Address(
        key, (Field("vlans"), Member("staff"), Field("address")), Facet.VALUE
    )
    old, successor = Entity(tenant, key, 1), Entity(tenant, key, 2)
    assert bind(address, old, Layer.LOCAL) != bind(address, successor, Layer.LOCAL)
    assert bind(address, old, Layer.LOCAL) != bind(address, old, Layer.EFFECTIVE)
    for wrong in (Key("Profile", "east"), Key("Edge", "west")):
        with pytest.raises(ValueError, match="owner"):
            bind(address, Entity(tenant, wrong, 1), Layer.LOCAL)


@pytest.mark.parametrize("number", [False, True, 0, -1])
def test_generation_is_a_positive_integer(tenant: Tenant, number: int) -> None:
    with pytest.raises(ValueError, match="generation"):
        Entity(tenant, Key("Edge", "east"), number)


def test_observations_and_external_identities_keep_their_scope(tenant: Tenant) -> None:
    native = ProfileIdentity("<selector>", 1)
    assert External(tenant, native) != External(Tenant("other", 7, UUID(int=1)), native)
    assert len({EvidenceId(1, 1), EvidenceId(2, 1), ProofId(1, 1)}) == 3
    assert (
        len(
            {
                Unknown("unread"),
                Absent(ProofId(1, 1)),
                Absent(ProofId(2, 1)),
                Inconsistent((EvidenceId(1, 2), EvidenceId(1, 3))),
            }
        )
        == 4
    )
