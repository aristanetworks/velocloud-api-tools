from ipaddress import IPv4Address
from typing import Annotated, Literal

import pytest
from pydantic import BaseModel, Field
from pyvelo.config.flatten import flatten, item_type, marked, under, within
from pyvelo.config.model import RESOURCES, ServiceGroup
from pyvelo.config.model_path import model_steps
from pyvelo.config.overlay import field_value
from pyvelo.config.ownership import (
    Atomic,
    CreateOnly,
    Kind,
    Ordered,
    OwnedWhenStated,
    Ref,
    Set,
    Tagged,
)
from schedule_documents import DOCS

WEB = ServiceGroup(kind="ServiceGroup", name="web", tcp=(443,))

type Names[T] = Annotated[tuple[T, ...], Set()]


class Inner(BaseModel):
    b: str | None = None


class Outer(BaseModel):
    a: int
    inner: Inner | None = None


class Entry(BaseModel):
    x: int


class Neighbors(BaseModel):
    n: dict[IPv4Address, Entry]


class Tags(BaseModel):
    tags: Annotated[tuple[str, ...], Set()] = ()
    names: Names[str] | None = None


class Rule(BaseModel):
    name: str
    action: str


class Policy(BaseModel):
    rules: Annotated[tuple[Rule, ...], Ordered("name")] = ()
    ports: tuple[int, ...] = ()


class Allow(BaseModel):
    kind: Literal["allow"] = "allow"


class Deny(BaseModel):
    kind: Literal["deny"] = "deny"
    log: bool = False


class Action(BaseModel):
    action: Annotated[Allow | Deny, Field(discriminator="kind")]
    whole: Annotated[Inner, Atomic()] = Inner()


class Tells(BaseModel):
    actions: dict[
        str, Annotated[Allow | Deny, Field(discriminator="kind"), Tagged("kind")]
    ] = {}


class Site(BaseModel):
    name: Annotated[str, CreateOnly()]
    profile: Annotated[str, Ref("Profile")]
    sites: dict[str, Outer] = {}


def test_granular_model_gives_a_leaf_per_field() -> None:
    flat = flatten(Outer(a=1, inner=Inner(b="x")))
    assert flat.leaves == {("a",): 1, ("inner", "b"): "x"}
    assert flat.fixed == frozenset()


@pytest.mark.parametrize("kind", RESOURCES)
def test_renamed_from_is_not_a_leaf(kind: Kind) -> None:
    found = {key.kind: r for key, r in DOCS.resources()}
    resource = found.get(kind, WEB)
    renamed = resource.model_copy(update={"renamed_from": "old"})
    assert flatten(renamed).leaves == flatten(resource).leaves


def test_none_field_gives_no_leaf() -> None:
    assert flatten(Outer(a=1)).leaves == {("a",): 1}


def test_empty_model_gives_an_empty_leaf() -> None:
    assert flatten(Outer(a=1, inner=Inner())).leaves == {("a",): 1, ("inner",): {}}


def test_keyed_map_entries_are_keyed_by_str() -> None:
    flat = flatten(Neighbors(n={IPv4Address("192.0.2.1"): Entry(x=5)}))
    assert flat.leaves == {("n", "192.0.2.1", "x"): 5}


def test_keyed_map_entries_take_the_value_default() -> None:
    flat = flatten(
        Site(name="s", profile="p", sites={"a b": Outer(a=1, inner=Inner())})
    )
    assert flat.leaves == {
        ("name",): "s",
        ("profile",): "p",
        ("sites", "a b", "a"): 1,
        ("sites", "a b", "inner"): {},
    }


def test_set_members_are_leaves() -> None:
    flat = flatten(Tags(tags=("x", "y"), names=("z",)))
    assert flat.leaves == {
        ("tags", "x"): True,
        ("tags", "y"): True,
        ("names", "z"): True,
    }


def test_ordered_gives_order_and_atomic_entries() -> None:
    rules = (Rule(name="r2", action="deny"), Rule(name="r1", action="allow"))
    flat = flatten(Policy(rules=rules))
    assert flat.leaves == {
        ("rules",): ["r2", "r1"],
        ("rules", "r2"): {"name": "r2", "action": "deny"},
        ("rules", "r1"): {"name": "r1", "action": "allow"},
        ("ports",): [],
    }


def test_empty_ordered_gives_no_leaf() -> None:
    assert flatten(Policy(ports=(2, 1))).leaves == {("ports",): [2, 1]}


def test_union_is_atomic() -> None:
    flat = flatten(Action(action=Deny(log=True), whole=Inner(b="y")))
    assert flat.leaves == {
        ("action",): {"kind": "deny", "log": True},
        ("whole",): {"b": "y"},
    }


def test_a_tagged_union_gives_a_leaf_per_field_of_its_member() -> None:
    value = Tells(actions={"a": Deny(log=True), "b": Allow()})
    flat = flatten(value)
    assert flat.leaves == {
        ("actions", "a", "kind"): "deny",
        ("actions", "a", "log"): True,
        ("actions", "b", "kind"): "allow",
    }
    assert field_value(Tells, "actions", flat.leaves) == value.actions
    step = model_steps(Tells, ("actions", "a", "log"))[-1]
    assert (step.role, step.shape) == ("field", Atomic())


def test_create_only_path_is_fixed() -> None:
    flat = flatten(Site(name="s", profile="p"))
    assert flat.leaves == {("name",): "s", ("profile",): "p"}
    assert flat.fixed == frozenset({("name",)})


class Leaving(BaseModel):
    a: int
    kept: Annotated[Inner | None, OwnedWhenStated()] = None


def test_an_absent_field_owned_when_stated_is_recorded() -> None:
    assert flatten(Leaving(a=1)).left == frozenset({("kept",)})
    assert flatten(Leaving(a=1, kept=Inner(b="x"))).left == frozenset()


def test_marked_puts_field_metadata_before_the_markers_inside() -> None:
    core, marks = marked(Annotated[tuple[str, ...], Set()] | None, (Ordered("name"),))  # pyright: ignore[reportOperatorIssue]  # valid at run time
    assert core == tuple[str, ...]
    assert marks == (Ordered("name"), Set())


def test_item_type_of_maps_lists_and_scalars() -> None:
    assert item_type(dict[str, int]) is int
    assert item_type(tuple[str, ...]) is str
    assert item_type(int) is object


def test_within_and_under_take_any_of_the_fields() -> None:
    assert within(("a", "b"), [("x",), ("a",)])
    assert not within(("ab",), [("a",)])
    assert under({("a", "b"): 1, ("c",): 2}, [("a",)]) == {("a", "b"): 1}
