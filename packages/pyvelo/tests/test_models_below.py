from typing import Annotated

from pydantic import Field
from pyvelo.core import Secret, VcoModel, can_hold_field, is_secret, models_below


class Leaf(VcoModel):
    word: Annotated[str, Secret()] = ""


class Big(VcoModel):
    numbers: list[int] = Field(default_factory=list)


class Entry(VcoModel):
    big: Big | None = None


class Segment(VcoModel):
    leaves: list[Leaf] = Field(default_factory=list)
    entries: dict[str, Entry] = Field(default_factory=dict)


class Root(VcoModel):
    leaf: Leaf = Field(default_factory=Leaf)
    segments: list[Segment] = Field(default_factory=list)


class Tree(VcoModel):
    children: list["Tree"] = Field(default_factory=list)


class Choice(VcoModel):
    either: Leaf | Big | None = None
    noted: Annotated[Entry, "note"] | None = None
    pair: tuple[Tree, int] | None = None


def test_models_below_starts_with_the_class_and_names_each_class_once() -> None:
    below = models_below(Root)
    assert below[0] is Root
    assert set(below) == {Root, Leaf, Segment, Entry, Big}
    assert len(below) == len(set(below))


def test_models_below_follows_unions_annotated_and_tuples() -> None:
    assert set(models_below(Choice)) == {Choice, Leaf, Big, Entry, Tree}


def test_models_below_of_a_class_that_holds_itself_ends() -> None:
    assert models_below(Tree) == (Tree,)


def test_models_below_of_a_class_that_holds_no_model_is_the_class_alone() -> None:
    assert models_below(Big) == (Big,)


def test_can_hold_field_finds_a_marked_field_below_the_class() -> None:
    assert can_hold_field(Root, is_secret)
    assert can_hold_field(Segment, is_secret)
    assert not can_hold_field(Entry, is_secret)
