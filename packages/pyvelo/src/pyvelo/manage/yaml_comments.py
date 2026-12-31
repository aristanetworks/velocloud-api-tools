"""Keeping full-line comments in place while ruamel.yaml nodes are edited.

ruamel.yaml keeps the comment lines that follow an entry in its *trailing
slot*: on the entry itself, or, when its value is a block collection, on that
collection's last entry and at its end. Lines taken from one entry's trailing
slot are given to another's so that edits do not drop them.
"""

from collections.abc import Mapping
from typing import TypeIs

from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark
from ruamel.yaml.tokens import CommentToken

type Key = str | int
type Container = dict[Key, object] | list[object]
type Owner = tuple[Container, Key] | None
"""The collection holding a container and its key there; None for the root."""
type Block = CommentedMap | CommentedSeq
# ruamel.yaml is untyped: its comment slots hold tokens, lists of tokens or None.
type _Slots = list[object]


def is_node(value: object) -> TypeIs[Block]:
    """Whether *value* is a ruamel.yaml collection."""
    return isinstance(value, CommentedMap | CommentedSeq)


def is_block(value: object) -> TypeIs[Block]:
    """Whether *value* is a ruamel.yaml collection written in block style."""
    return is_node(value) and not value.fa.flow_style()


def is_flow(value: object) -> bool:
    """Whether *value* is a ruamel.yaml collection written in flow style."""
    return is_node(value) and not is_block(value)


def set_style(value: object, *, flow: bool) -> None:
    """Write *value* in flow or block style, if it is a ruamel.yaml collection."""
    if not is_node(value):
        return
    if flow:
        value.fa.set_flow_style()
    else:
        value.fa.set_block_style()


def stored_key(mapping: Mapping[Key, object], text: str) -> Key | None:
    """The key of *mapping* that a file reads as *text*, if it has one."""
    if text in mapping:
        return text
    return next((key for key in mapping if str(key) == text), None)


def keys_of(container: Container) -> list[Key]:
    """The keys of a mapping or the indexes of a sequence."""
    if isinstance(container, dict):
        return list(container)
    return list(range(len(container)))


def line_span(container: Container, key: Key) -> range:
    """The lines, counted from 0, from the entry at *key* to the end of its value."""
    if not is_node(container):
        return range(0)
    start: int = (
        container.lc.key(key)[0]
        if isinstance(container, CommentedMap)
        else container.lc.item(key)[0]
    )
    return range(start, _end_line(container, key) + 1)


def _end_line(container: Block, key: Key) -> int:
    value: object = container[key]
    line: int = (
        container.lc.value(key)[0]
        if isinstance(container, CommentedMap)
        else container.lc.item(key)[0]
    )
    if is_node(value) and len(value) > 0:
        return max(line, *(_end_line(value, k) for k in keys_of(value)))
    return line


def drop_comments(container: Container, key: Key) -> None:
    """Forget the comments kept at the entry *key*, which is gone."""
    if is_node(container):
        _items(container).pop(key, None)


def take_item_comments(sequence: Container) -> dict[Key, _Slots]:
    """Remove and return the comments kept at each item of *sequence*."""
    if not is_node(sequence):
        return {}
    items = _items(sequence)
    taken = dict(items)
    items.clear()
    return taken


def put_item_comments(sequence: Container, comments: dict[Key, _Slots]) -> None:
    """Keep *comments* at the items of *sequence*."""
    if is_node(sequence):
        _items(sequence).update(comments)


def _items(container: Block) -> dict[Key, _Slots]:
    items: dict[Key, _Slots] = container.ca.items
    return items


def _end(container: Block) -> _Slots | None:
    end: _Slots | None = container.ca.end
    return end


def _header(container: Block) -> _Slots | None:
    header: _Slots | None = container.ca.comment
    return header


def _trailing_index(container: Block) -> int:
    return 2 if isinstance(container, CommentedMap) else 0


def _slot(container: Container, key: Key) -> tuple[Block, Key, list[Block]] | None:
    """Where the entry's trailing lines are kept, and the block values passed into."""
    if not is_block(container):
        return None
    passed: list[Block] = []
    value: object = container[key]
    while is_block(value) and len(value) > 0:
        passed.append(value)
        container, key = value, keys_of(value)[-1]
        value = container[key]
    return container, key, passed


def take_trailing(container: Container, key: Key) -> str:
    """Remove and return the comment lines that follow the entry at *key*."""
    slot = _slot(container, key)
    if slot is None:
        return ""
    node, at_key, passed = slot
    entry = _items(node).get(at_key)
    lines = _split(entry, _trailing_index(node)) if entry else ""
    for value in reversed(passed):
        ending = _end(value)
        if ending:
            lines += _text(ending)
            ending.clear()
    return lines


def take_leading(container: Container, owner: Owner) -> str:
    """Remove and return the comment lines before the first entry of *container*."""
    places = _headers(container, owner)
    if not places:
        return ""
    slots, at = places[0]
    lines = _split(slots, at) + _text(slots[at + 1])
    for other, other_at in places:
        _split(other, other_at)
        other[other_at + 1] = None
    return lines


def take_before(container: Container, key: Key) -> str:
    """Remove and return the comment lines kept just before the entry at *key*."""
    entry = _items(container).get(key) if is_block(container) else None
    if not entry:
        return ""
    lines = _text(entry[1])
    entry[1] = None
    return lines


def _text(tokens: object) -> str:
    return "".join(" " * t.column + t.value for t in _tokens(tokens))


def _split(slots: _Slots, at: int) -> str:
    """Keep the end-of-line comment at *slots[at]*; remove and return the rest."""
    token = slots[at]
    if not isinstance(token, CommentToken):
        return ""
    end_of_line, _, lines = token.value.partition("\n")
    if lines:
        if end_of_line:
            token.value = end_of_line + "\n"
        else:
            slots[at] = None
    return lines


def give_trailing(container: Container, key: Key, lines: str) -> None:
    """Write *lines* after the entry at *key*, after any lines already there."""
    slot = _slot(container, key) if lines else None
    if slot is None:
        return
    node, at_key, _ = slot
    at = _trailing_index(node)
    entry = _items(node).setdefault(at_key, [None, None, None, None])
    token = entry[at]
    if isinstance(token, CommentToken):
        token.value = token.value.removesuffix("\n") + "\n" + lines
    else:
        entry[at] = CommentToken("\n" + lines, CommentMark(0))


def give_leading(container: Container, owner: Owner, lines: str) -> None:
    """Write *lines* before the first entry of *container*."""
    if not lines or not is_block(container):
        return
    places = _headers(container, owner)
    if not places:
        created: _Slots = [None, None]
        container.ca.comment = created
        places = [(created, 0)]
    slots, at = places[0]
    slots[at + 1] = [*_tokens(slots[at + 1]), CommentToken(lines, CommentMark(0))]


def _headers(container: Container, owner: Owner) -> list[tuple[_Slots, int]]:
    """Each place holding the comments before *container*'s first entry.

    The owning mapping's entry holds the copy written; the container holds another.
    """
    places: list[tuple[_Slots, int]] = []
    if owner is not None and isinstance(owner[0], CommentedMap):
        entry = _items(owner[0]).get(owner[1])
        if entry is not None:
            places.append((entry, 2))
    header = _header(container) if is_block(container) else None
    if header is not None:
        places.append((header, 0))
    return places


def _tokens(value: object) -> list[CommentToken]:
    return (
        [t for t in value if isinstance(t, CommentToken)]
        if isinstance(value, list)
        else []
    )
