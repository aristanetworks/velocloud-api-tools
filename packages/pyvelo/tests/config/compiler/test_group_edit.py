from ipaddress import IPv4Network

import pytest
from compiler_examples import PREFIX
from compiler_readings import TENANT
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.issues import ProofId
from pyvelo.config.compiler.publish import NoChange
from pyvelo.config.compiler.publish.groups import GroupBase, GroupEdit, edit_group
from pyvelo.config.compiler.values import Absent
from pyvelo.core.json import Json, copy_json


def test_prefix_change_retains_network_metadata_and_domain_without_a_later_edit() -> (
    None
):
    original_domain: dict[str, Json] = {"domain": "Example.org", "extra": [False]}
    old: dict[str, Json] = {
        "ip": "192.0.2.7",
        "mask": 24,
        "rule_type": "prefix",
        "extra": 1,
    }
    row: dict[str, Json] = {
        "id": 3,
        "name": "set",
        "type": "address_group",
        "data": [old, original_domain],
    }
    base = GroupBase(TENANT, row)
    before = copy_json(row)
    network = IPv4Network("192.0.2.0/24")
    request = edit_group(GroupEdit(addresses=frozenset({network, PREFIX})), base)
    assert isinstance(request, UpdateObjectGroup)
    assert isinstance(request.data, list)
    assert request.data[0] == old
    assert request.data[-1] == original_domain
    later = {"domain": "later.example.org"}
    next_base = GroupBase(TENANT, {**row, "data": [*request.data]})
    second = edit_group(
        GroupEdit(domains=frozenset({"example.org", later["domain"]})), next_base
    )
    assert isinstance(second, UpdateObjectGroup)
    assert isinstance(second.data, list)
    assert second.data == [*request.data, later]
    assert later not in request.data
    assert request.id_ == 3
    assert request.enterprise_id == TENANT.enterprise_id
    assert isinstance(
        edit_group(
            GroupEdit(
                addresses=frozenset({network}), domains=frozenset({"example.org"})
            ),
            base,
        ),
        NoChange,
    )
    assert before == row
    interleaved = GroupBase(TENANT, {**row, "data": [original_domain, old]})
    assert isinstance(
        edit_group(GroupEdit(addresses=frozenset({network})), interleaved), NoChange
    )
    with pytest.raises(PutError):
        edit_group(GroupEdit(addresses=frozenset({PREFIX})), base)


def test_only_proven_absence_can_create_a_nonempty_group() -> None:
    base = GroupBase(TENANT, Absent(ProofId(1, 1)))
    create = edit_group(GroupEdit(name="set", addresses=frozenset({PREFIX})), base)
    assert isinstance(create, InsertObjectGroup)
    assert create.enterprise_id == TENANT.enterprise_id
    assert create.type_ == "address_group"
    assert create.data == [
        {"ip": "203.0.113.0", "mask": "255.255.255.0", "rule_type": "prefix"}
    ]
    with pytest.raises(PutError):
        edit_group(GroupEdit(name="set"), base)
    with pytest.raises(PutError):
        edit_group(GroupEdit(name="set"), GroupBase(TENANT, {}))
