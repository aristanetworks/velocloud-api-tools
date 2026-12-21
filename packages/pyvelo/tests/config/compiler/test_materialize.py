from dataclasses import replace

from compiler_examples import NEW
from compiler_publication import scenario
from compiler_readings import TENANT
from pyvelo.client.schemas.configuration import UpdateConfigurationModule
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.coverage import Unit
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.publish import Hold, Output, VerifiedBindings
from pyvelo.config.compiler.publish.materialize import Contract, Prepared, materialize
from pyvelo.core.identity import AddressGroupId
from pyvelo.core.json import copy_json


async def test_only_verified_outputs_and_a_complete_versioned_module_can_publish() -> (
    None
):
    case = await scenario()
    first, second = case.dag.nodes.values()
    reading = await case.read()
    assert reading.identities
    pins = VerifiedBindings(reading.identities, case.baseline.bindings)
    contract = Contract(case.plan)
    assert materialize(second, reading, pins, contract) == Hold("unbound")
    create = materialize(first, reading, pins, contract)
    assert isinstance(create, Prepared)
    assert isinstance(create.request, InsertObjectGroup)
    made = await case.reader.fake.client().insert_object_group(create.request)
    current = await case.read()
    assert current.identities
    group = current.identities.address_groups.lookup_key(AddressGroupId(made.id_))
    output = Output(first.ordinal, Binding(NEW, External(TENANT, group)))
    bound = VerifiedBindings(current.identities, pins.existing, (output,))
    base = next(m for m in current.modules if m.unit == second.unit)
    before = copy_json(base.row)
    for field, code in (("refs", "coverage"), ("version", "version")):
        row = copy_json(base.row)
        del row[field]
        invalid = replace(
            current,
            modules=tuple(
                replace(m, row=row) if m is base else m for m in current.modules
            ),
        )
        held = materialize(second, invalid, bound, contract)
        assert isinstance(held, Hold)
        assert held.code == code
    stale = replace(
        current, capabilities=replace(current.capabilities, release="other")
    )
    assert materialize(second, stale, bound, contract) == Hold("stale")
    assert materialize(
        second, current, replace(bound, outputs=(replace(output, ordinal=9),)), contract
    ) == Hold("unbound")
    prepared = materialize(second, current, bound, contract)
    assert isinstance(prepared, Prepared)
    request = prepared.request
    assert isinstance(request, UpdateConfigurationModule)
    assert request.version == base.row["version"]
    assert request.return_data is False
    assert isinstance(second.unit, Unit)
    assert request.configuration_module_id == second.unit.module_id
    assert request.update.refs
    assert base.row == before
