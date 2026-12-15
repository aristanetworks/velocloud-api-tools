from pyvelo.config.compare import FieldChange, FieldOutcome
from pyvelo.config.flatten import Flat
from pyvelo.config.state import state_after, with_changes
from pyvelo.core.json import ABSENT, Value

ADDRESS = ("vlans", "g", "address")


def flat(leaves: dict[tuple[str, ...], object]) -> Flat:
    return Flat(leaves, frozenset())  # pyright: ignore[reportArgumentType]


def change(path: tuple[str, ...], desired: Value) -> FieldChange:
    return FieldChange(path, FieldOutcome.APPLY, ABSENT, desired, ABSENT)


def test_state_after_keeps_held_paths_from_previous() -> None:
    previous = flat({ADDRESS: "a"})
    desired = flat({ADDRESS: "b", ("x",): 1})
    assert state_after(previous, desired, {("vlans",)}) == flat(
        {ADDRESS: "a", ("x",): 1}
    )


def test_state_after_of_a_new_resource_omits_held_paths() -> None:
    desired = flat({ADDRESS: "b", ("x",): 1})
    assert state_after(None, desired, {("vlans",)}) == flat({("x",): 1})


def test_with_changes_sets_and_removes() -> None:
    previous = flat({("a",): 1, ("b",): 2})
    changes = [change(("a",), 5), change(("b",), ABSENT), change(("c",), 3)]
    assert with_changes(previous, changes) == flat({("a",): 5, ("c",): 3})
