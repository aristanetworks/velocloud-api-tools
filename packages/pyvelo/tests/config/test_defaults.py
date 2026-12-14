from dataclasses import replace
from pathlib import Path

from pyvelo.config.defaults import with_defaults
from pyvelo.config.flatten import Flat, flatten
from pyvelo.config.load import Documents, load_documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import plan
from pyvelo.config.validate import check

DATA = Path(__file__).parent / "hub_and_spokes"
KEY = ResourceKey("Edge", "ut1-spoke-1")


def documents() -> Documents:
    return check(load_documents(DATA))


def observed_with(licence: str) -> Flat:
    base = flatten(documents().edges[KEY.name])
    return Flat({**base.leaves, ("licence",): licence}, base.fixed)


def licence_changes(docs: Documents, observed: Flat) -> list[object]:
    result = plan(docs, {KEY: observed}, {KEY: observed}, {KEY})
    return [
        change
        for comparison in result.resources
        if comparison.key == KEY
        for change in comparison.changes
        if change.path == ("licence",)
    ]


def test_new_edge_without_licence_gets_the_target_default() -> None:
    assert with_defaults(documents(), {}).edges[KEY.name].licence == "lab-licence"


def test_stated_licence_is_kept() -> None:
    docs = documents()
    stated = docs.edges[KEY.name].model_copy(update={"licence": "pro"})
    docs = replace(docs, edges={**docs.edges, KEY.name: stated})
    assert with_defaults(docs, {}).edges[KEY.name].licence == "pro"


def test_existing_edge_without_licence_keeps_the_vco_licence() -> None:
    docs = documents()
    observed = observed_with("other")
    assert with_defaults(docs, {KEY: observed}).edges[KEY.name].licence == "other"
    assert licence_changes(docs, observed) == []


def test_changing_the_default_leaves_existing_edges() -> None:
    docs = documents()
    docs = replace(docs, target=docs.target.model_copy(update={"licence": "new"}))
    assert licence_changes(docs, observed_with("lab-licence")) == []
