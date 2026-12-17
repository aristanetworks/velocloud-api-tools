"""Setting, inserting, removing and moving entries of a loaded YAML document.

Each operation keeps the comment lines around the entries it touches.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from ruamel.yaml.comments import CommentedMap, CommentedSeq

from pyvelo.config.yaml_comments import (
    Key,
    give_leading,
    give_trailing,
    is_block,
    keys_of,
    take_before,
    take_leading,
    take_trailing,
)
from pyvelo.core.json import Json, is_dict, is_list

type Container = dict[str, object] | list[object]


@dataclass(frozen=True)
class Emptied:
    """A collection whose last entry was removed, with the lines that entry carried."""

    container: Container
    owner: tuple[Container, Key]
    """The collection holding *container*, and its key there."""
    lines: str


def node(value: Json, *, flow: bool | None = None) -> object:
    """*value* as a ruamel.yaml node, in flow style when it holds no collection."""
    built: CommentedMap | CommentedSeq
    if is_dict(value):
        built = CommentedMap((key, node(item)) for key, item in value.items())
        items = list(value.values())
    elif is_list(value):
        built = CommentedSeq(node(item) for item in value)
        items = value
    else:
        return value
    if flow is None:
        flow = not any(isinstance(i, dict | list) for i in items)
    if flow:
        built.fa.set_flow_style()
    else:
        built.fa.set_block_style()
    return built


def put_entry(
    mapping: dict[str, object], key: str, value: Json, *, flow: bool | None = None
) -> object:
    """Set *key* to *value*, last when new; a flow collection it replaces stays flow."""
    if key in mapping:
        old = mapping[key]
        owner = (mapping, key)
        header = take_leading(old, owner) if is_block(old) and len(old) else ""
        lines = take_trailing(mapping, key)
        was_flow = isinstance(old, CommentedMap | CommentedSeq) and not is_block(old)
        new = mapping[key] = node(value, flow=True if was_flow else flow)
        if is_block(new) and len(new):
            give_leading(new, owner, header)
        else:
            lines = header + lines
    else:
        keys = keys_of(mapping)
        lines = take_trailing(mapping, keys[-1]) if keys else ""
        mapping[key] = node(value, flow=flow)
    give_trailing(mapping, key, lines)
    return mapping[key]


def insert_item(sequence: list[object], index: int, value: Json) -> None:
    """Insert *value* at *index*, before the comment lines that preceded that place."""
    lines = take_trailing(sequence, index - 1) if index else ""
    sequence.insert(index, node(value))
    give_trailing(sequence, index, lines)


def replace_item(sequence: list[object], index: int, value: Json) -> None:
    """Set the item at *index* to *value*."""
    lines = take_trailing(sequence, index)
    sequence[index] = node(value)
    give_trailing(sequence, index, lines)


def remove_entry(
    container: Container, key: Key, owner: tuple[Container, Key] | None
) -> Emptied | None:
    """Delete the entry at *key*; when that empties *container*, what `finish` needs."""
    keys = keys_of(container)
    lines = take_before(container, key) + take_trailing(container, key)
    at = keys.index(key)
    if isinstance(container, dict) and isinstance(key, str):
        del container[key]
        if isinstance(container, CommentedMap):
            container.ca.items.pop(key, None)
    elif isinstance(container, list) and isinstance(key, int):
        del container[key]
    if at:
        give_trailing(container, keys[at - 1], lines)
    elif container:
        give_leading(container, owner, lines)
    elif owner is not None:
        return Emptied(container, owner, lines)
    return None


def finish(emptied: Sequence[Emptied]) -> None:
    """Place each emptied collection's lines, after its refill or after it."""
    for record in emptied:
        container, owner = record.container, record.owner
        if container:
            give_trailing(container, keys_of(container)[-1], record.lines)
            continue
        lines = take_leading(container, owner) + record.lines
        if isinstance(container, CommentedMap | CommentedSeq):
            container.fa.set_flow_style()
        give_trailing(*owner, lines)


def reorder(
    sequence: list[object], owner: tuple[Container, Key], moved: Sequence[int]
) -> None:
    """Put the items in the order *moved* names by old index; comments go with them."""
    last = len(sequence) - 1
    after = take_trailing(sequence, last)
    leading = [take_leading(sequence, owner)]
    leading += [take_trailing(sequence, i) for i in range(last)]
    items = list(sequence)
    comments: dict[int, object] = {}
    if isinstance(sequence, CommentedSeq):
        comments = dict(sequence.ca.items)
        sequence.ca.items.clear()
    sequence.clear()
    sequence.extend(items[i] for i in moved)
    for new, old in enumerate(moved):
        if old in comments and isinstance(sequence, CommentedSeq):
            sequence.ca.items[new] = comments[old]
        if new:
            give_trailing(sequence, new - 1, leading[old])
        else:
            give_leading(sequence, owner, leading[old])
    give_trailing(sequence, last, after)
