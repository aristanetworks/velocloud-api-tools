from config_strategies import Drawn, documents, edges, targets
from drawn_documents import as_documents
from hypothesis import assume, example, given
from hypothesis import strategies as st
from pyvelo.manage.model import Edge, ResourceKey, Target
from pyvelo.manage.operations.change import SetDeviceSecretsOff
from pyvelo.manage.operations.create import CreateProfile, ProvisionEdge
from pyvelo.manage.plan import plan_offline
from pyvelo.manage.schedule import Schedule, schedule
from pyvelo.manage.steps import Call, Write
from schedule_documents import retiring
from schedule_helpers import between, outcome, solo_example

WRITES_PER_PROFILE = 4
WRITES_PER_EDGE = 1
NOT_YET = "is not supported yet"


@given(targets(), documents())
@example(*solo_example())
def test_every_generated_build_is_safe(target: Target, drawn: Drawn) -> None:
    docs = as_documents(target, drawn)
    steps = schedule(plan_offline(docs), docs, {}).steps
    calls = [(i, s.operation) for i, s in enumerate(steps) if isinstance(s, Call)]
    creates = [(i, op) for i, op in calls if isinstance(op, CreateProfile)]
    assert [op.resource for _, op in creates] == [
        ResourceKey("Profile", drawn.profile.name)
    ]
    created = {op.resource: i for i, op in creates}
    provisions = [(i, op) for i, op in calls if isinstance(op, ProvisionEdge)]
    assert all(created[op.profile] < i for i, op in provisions)
    assert len(provisions) == len(drawn.edges)
    assert sum(isinstance(s, Write) for s in steps) == (
        WRITES_PER_PROFILE * len(created) + WRITES_PER_EDGE * len(drawn.edges)
    )
    for i, op in provisions:
        assert steps[i + 1] == Call(SetDeviceSecretsOff(op.resource))


@given(targets(), st.data())
def test_every_generated_change_is_safe(target: Target, data: st.DataObject) -> None:
    d1 = data.draw(documents())
    d2 = data.draw(documents(profile_name=d1.profile.name))
    earlier = {e.name: e for e in d1.edges}
    kept: list[Edge] = []
    for drawn in d2.edges:
        before = earlier.get(drawn.name)
        if before is None:
            kept.append(drawn)
            continue
        assume(before.model in d2.profile.models)
        edge = data.draw(edges(d2.profile, drawn.name, model=before.model))
        kept.append(edge.model_copy(update={"licence": before.licence}))
    d2 = Drawn(d2.profile, tuple(kept), d2.address_groups, d2.service_groups)
    docs1, docs2 = as_documents(target, d1), as_documents(target, d2)
    stated = {key for key, _ in docs2.resources()}
    docs2 = retiring(docs2, *(key for key, _ in docs1.resources() if key not in stated))
    plan, observed = between(docs1, docs2)
    result = outcome(lambda: schedule(plan, docs2, observed))
    assert isinstance(result, Schedule) or (
        result.step == "refused" and all(p.endswith(NOT_YET) for p in result.problems)
    ), result
