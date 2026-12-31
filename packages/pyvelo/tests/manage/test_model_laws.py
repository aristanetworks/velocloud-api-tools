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
from pyvelo.core.json import Json, JsonPath, is_dict, is_list, map_nodes
from pyvelo.manage.flatten import flatten
from pyvelo.manage.model import Edge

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


def reordered(path: JsonPath, value: Json) -> Json:
    if is_dict(value):
        return dict(reversed(value.items()))
    if is_list(value) and path and path[-1] in SET_FIELDS:
        return value[::-1]
    return value


@given(pairs())
def test_flatten_is_injective(pair: tuple[BaseModel, BaseModel]) -> None:
    a, b = pair
    assert (flatten(a) == flatten(b)) == (a == b)


@given(values())
def test_flatten_ignores_mapping_and_set_order(value: BaseModel) -> None:
    dumped = value.model_dump(mode="json")
    shuffled = map_nodes(dumped, reordered)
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
