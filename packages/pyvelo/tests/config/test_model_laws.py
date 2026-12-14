from typing import cast

import yaml
from config_strategies import (
    Drawn,
    address_groups,
    documents,
    edges,
    profiles,
    targets,
)
from hypothesis import given
from hypothesis import strategies as st
from pydantic import BaseModel
from pyvelo.config.flatten import flatten
from pyvelo.config.model import Edge

SET_FIELDS = frozenset({"vlans", "prefixes"})


def values() -> st.SearchStrategy[BaseModel]:
    return st.one_of(
        targets(),
        address_groups(),
        profiles(),
        profiles().flatmap(edges),
    )


def pairs() -> st.SearchStrategy[tuple[BaseModel, BaseModel]]:
    kinds: list[st.SearchStrategy[BaseModel]] = [
        targets(),
        address_groups(),
        profiles(),
        profiles().flatmap(edges),
    ]
    independent = st.one_of(*(st.tuples(k, k) for k in kinds))
    same = st.one_of(*kinds).map(lambda v: (v, v))
    return independent | same


def reordered(value: object, key: str = "") -> object:
    if isinstance(value, dict):
        items = cast("dict[str, object]", value).items()
        return {k: reordered(v, k) for k, v in reversed(list(items))}
    if isinstance(value, list):
        members = [reordered(v) for v in cast("list[object]", value)]
        return members[::-1] if key in SET_FIELDS else members
    return value


@given(pairs())
def test_flatten_is_injective(pair: tuple[BaseModel, BaseModel]) -> None:
    a, b = pair
    assert (flatten(a) == flatten(b)) == (a == b)


@given(values())
def test_flatten_ignores_mapping_and_set_order(value: BaseModel) -> None:
    dumped = value.model_dump(mode="json")
    shuffled = reordered(dumped)
    again = type(value).model_validate(shuffled)
    assert flatten(again) == flatten(value)


@given(documents())
def test_documents_round_trip_through_yaml(drawn: Drawn) -> None:
    resources: list[BaseModel] = [
        drawn.profile,
        *drawn.edges,
        *drawn.address_groups,
    ]
    for value in resources:
        text = yaml.safe_dump(value.model_dump(mode="json"))
        assert type(value).model_validate(yaml.safe_load(text)) == value


@given(profiles().flatmap(edges))
def test_fixed_paths_of_an_edge(edge: Edge) -> None:
    assert flatten(edge).fixed == {("model",)}
