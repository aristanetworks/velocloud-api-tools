"""Setting, inserting, removing and moving entries of a loaded YAML document.

Each operation keeps the comment lines around the entries it touches.
"""

from collections.abc import Sequence
from dataclasses import dataclass

from ruamel.yaml.comments import CommentedMap, CommentedSeq

from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.flatten import item_type, unwrap
from pyvelo.manage.model_path import annotation_at, written_key
from pyvelo.manage.yaml_comments import (
    Container,
    Key,
    Owner,
    drop_comments,
    give_leading,
    give_trailing,
    is_block,
    is_flow,
    keys_of,
    put_item_comments,
    set_style,
    stored_key,
    take_before,
    take_item_comments,
    take_leading,
    take_trailing,
)


@dataclass(frozen=True)
class Emptied:
    """A collection whose last entry was removed, with the lines that entry carried."""

    container: Container
    owner: tuple[Container, Key]
    """The collection holding *container*, and its key there."""
    lines: str


type Node = CommentedMap | CommentedSeq | Json
"""A value as ruamel.yaml writes it."""


def node(value: Json, annotation: object, *, flow: bool | None = None) -> Node:
    """*value*, annotated *annotation* in the model, as a node.

    It is in flow style when it holds no collection.
    """
    built: CommentedMap | CommentedSeq
    if is_dict(value):
        built = CommentedMap(
            (
                written_key(annotation, key),
                node(item, annotation_at(annotation, (key,))),
            )
            for key, item in value.items()
        )
        items = list(value.values())
    elif is_list(value):
        within = item_type(unwrap(annotation)[0])
        built = CommentedSeq(node(item, within) for item in value)
        items = value
    else:
        return value
    if flow is None:
        flow = not any(isinstance(i, dict | list) for i in items)
    set_style(built, flow=flow)
    return built


def put_entry(
    mapping: dict[Key, object], name: Key, new: Node, *, after: str | None = None
) -> Key:
    """Set the entry read as *name* to *new*; return its key, kept as written.

    A flow collection it replaces stays flow. A new entry goes right after *after*
    when the mapping holds it, else last.
    """
    key = stored_key(mapping, str(name))
    if key is not None:
        old = mapping[key]
        owner = (mapping, key)
        header = take_leading(old, owner) if is_block(old) and len(old) else ""
        lines = take_trailing(mapping, key)
        if is_flow(old):
            set_style(new, flow=True)
        mapping[key] = new
        if is_block(new) and len(new):
            give_leading(new, owner, header)
        else:
            lines = header + lines
        give_trailing(mapping, key, lines)
        return key
    if isinstance(mapping, CommentedMap) and after is not None and after in mapping:
        lines = take_trailing(mapping, after)
        mapping.insert(list(mapping).index(after) + 1, name, new)
    else:
        keys = keys_of(mapping)
        lines = take_trailing(mapping, keys[-1]) if keys else ""
        mapping[name] = new
    give_trailing(mapping, name, lines)
    return name


def insert_item(sequence: list[object], index: int, new: Node) -> None:
    """Insert *new* at *index*, before the comment lines that preceded that place."""
    lines = take_trailing(sequence, index - 1) if index else ""
    sequence.insert(index, new)
    give_trailing(sequence, index, lines)


def replace_item(sequence: list[object], index: int, new: Node) -> None:
    """Set the item at *index* to *new*."""
    lines = take_trailing(sequence, index)
    sequence[index] = new
    give_trailing(sequence, index, lines)


def remove_entry(container: Container, key: Key, owner: Owner) -> Emptied | None:
    """Delete the entry at *key*; when that empties *container*, what `finish` needs."""
    keys = keys_of(container)
    lines = take_before(container, key) + take_trailing(container, key)
    at = keys.index(key)
    if isinstance(container, dict):
        del container[key]
        drop_comments(container, key)
    elif isinstance(key, int):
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
        set_style(container, flow=True)
        give_trailing(*owner, lines)


def reorder(sequence: list[object], owner: Owner, moved: Sequence[int]) -> None:
    """Put the items in the order *moved* names by old index; comments go with them."""
    last = len(sequence) - 1
    after = take_trailing(sequence, last)
    leading = [take_leading(sequence, owner)]
    leading += [take_trailing(sequence, i) for i in range(last)]
    items = list(sequence)
    comments = take_item_comments(sequence)
    sequence.clear()
    sequence.extend(items[i] for i in moved)
    put_item_comments(
        sequence,
        {new: comments[old] for new, old in enumerate(moved) if old in comments},
    )
    for new, old in enumerate(moved):
        if new:
            give_trailing(sequence, new - 1, leading[old])
        else:
            give_leading(sequence, owner, leading[old])
    give_trailing(sequence, last, after)
