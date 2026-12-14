from collections.abc import Mapping

from config_strategies import Drawn, documents, edges, targets
from hypothesis import assume, example, given
from hypothesis import strategies as st
from pyvelo.config import operations as ops
from pyvelo.config.load import Documents
from pyvelo.config.model import Edge, ResourceKey, Target
from pyvelo.config.plan import Plan, plan_offline
from pyvelo.config.read import Observation
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import schedule
from pyvelo.config.steps import Call, Write
from schedule_helpers import as_documents, between, solo_example

WRITES_PER_PROFILE = 4
WRITES_PER_EDGE = 1
NOT_YET = "is not supported yet"


@given(targets(), documents())
@example(*solo_example())
def test_every_generated_build_is_safe(target: Target, drawn: Drawn) -> None:
    docs = as_documents(target, drawn)
    steps = schedule(plan_offline(docs), docs, {}).steps
    calls = [(i, s.operation) for i, s in enumerate(steps) if isinstance(s, Call)]
    created = {op.resource: i for i, op in calls if isinstance(op, ops.CreateProfile)}
    provisions = [(i, op) for i, op in calls if isinstance(op, ops.ProvisionEdge)]
    assert all(created[op.profile] < i for i, op in provisions)
    assert len(provisions) == len(drawn.edges)
    assert sum(isinstance(s, Write) for s in steps) == (
        WRITES_PER_PROFILE * len(created) + WRITES_PER_EDGE * len(drawn.edges)
    )
    for i, op in provisions:
        assert steps[i + 1] == Call(ops.SetDeviceSecretsOff(op.resource))


@given(targets(), st.data())
def test_every_generated_change_is_safe(target: Target, data: st.DataObject) -> None:
    d1 = data.draw(documents())
    d2 = data.draw(documents(profile_name=d1.profile.name))
    models = {e.name: e.model for e in d1.edges}
    kept: list[Edge] = []
    for drawn in d2.edges:
        model = models.get(drawn.name)
        if model is None:
            kept.append(drawn)
            continue
        assume(model in d2.profile.models)
        kept.append(
            data.draw(edges(d2.profile, drawn.name, licensed=True, model=model))
        )
    d2 = Drawn(d2.profile, tuple(kept), d2.address_groups)
    docs1, docs2 = as_documents(target, d1), as_documents(target, d2)
    plan, observed = between(docs1, docs2)
    refused = _refusal(plan, docs2, observed)
    assert refused is None or (
        refused.step == "refused" and all(p.endswith(NOT_YET) for p in refused.problems)
    ), refused


def _refusal(
    plan: Plan, desired: Documents, observed: Mapping[ResourceKey, Observation]
) -> ScheduleRefused | None:
    try:
        _ = schedule(plan, desired, observed)
    except ScheduleRefused as refused:
        return refused
    return None
