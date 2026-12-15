from dataclasses import replace

from pyvelo.config.compare import FieldChange
from pyvelo.config.defaults import with_defaults
from pyvelo.config.flatten import Flat, flatten
from pyvelo.config.load import Documents
from pyvelo.config.plan import plan
from schedule_documents import DOCS, SPOKE_1


def observed_with(licence: str) -> Flat:
    base = flatten(DOCS.edges[SPOKE_1.name])
    return Flat({**base.leaves, ("licence",): licence}, base.fixed)


def licence_changes(docs: Documents, observed: Flat) -> list[FieldChange]:
    result = plan(docs, {SPOKE_1: observed}, {SPOKE_1: observed}, {SPOKE_1})
    return [
        change
        for comparison in result.resources
        if comparison.key == SPOKE_1
        for change in comparison.changes
        if change.path == ("licence",)
    ]


def test_new_edge_without_licence_gets_the_target_default() -> None:
    assert with_defaults(DOCS, {}).edges[SPOKE_1.name].licence == "lab-licence"


def test_stated_licence_is_kept() -> None:
    docs = DOCS
    stated = docs.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    docs = replace(docs, edges={**docs.edges, SPOKE_1.name: stated})
    assert with_defaults(docs, {}).edges[SPOKE_1.name].licence == "pro"


def test_existing_edge_without_licence_keeps_the_vco_licence() -> None:
    docs = DOCS
    observed = observed_with("other")
    assert (
        with_defaults(docs, {SPOKE_1: observed}).edges[SPOKE_1.name].licence == "other"
    )
    assert licence_changes(docs, observed) == []


def test_changing_the_default_leaves_existing_edges() -> None:
    docs = DOCS
    docs = replace(docs, target=docs.target.model_copy(update={"licence": "new"}))
    assert licence_changes(docs, observed_with("lab-licence")) == []
