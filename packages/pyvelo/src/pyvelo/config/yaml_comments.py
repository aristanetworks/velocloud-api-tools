"""Keeping full-line comments in place while ruamel.yaml nodes are edited.

ruamel.yaml keeps the comment lines that follow an entry in its *trailing
slot*: on the entry itself, or, when its value is a block collection, on that
collection's last entry and at its end. Lines taken from one entry's trailing
slot are given to another's so that edits do not drop them.
"""

from typing import TypeIs

from ruamel.yaml.comments import CommentedMap, CommentedSeq
from ruamel.yaml.error import CommentMark
from ruamel.yaml.tokens import CommentToken

type Key = str | int
type Block = CommentedMap | CommentedSeq
type Owner = tuple[object, Key] | None
"""The collection holding a container and its key there; None for the root."""


def is_block(value: object) -> TypeIs[Block]:
    """Whether *value* is a ruamel.yaml collection written in block style."""
    return isinstance(value, CommentedMap | CommentedSeq) and not value.fa.flow_style()


def keys_of(container: object) -> list[Key]:
    """The keys of a mapping or the indexes of a sequence."""
    if isinstance(container, dict):
        return [str(key) for key in container]
    return list(range(len(container))) if isinstance(container, list) else []


def _slot(container: object, key: Key) -> tuple[Block, Key, int] | None:
    if not is_block(container):
        return None
    value: object = container[key]
    if is_block(value) and len(value) > 0:
        return _slot(value, keys_of(value)[-1])
    return container, key, 2 if isinstance(container, CommentedMap) else 0


def take_trailing(container: object, key: Key) -> str:
    """Remove and return the comment lines that follow the entry at *key*."""
    if not is_block(container):
        return ""
    value: object = container[key]
    if is_block(value) and len(value) > 0:
        lines = take_trailing(value, keys_of(value)[-1])
        ending: list[object] | None = value.ca.end
        if ending:
            lines += _text(ending)
            ending.clear()
        return lines
    entry: list[object] | None = container.ca.items.get(key)
    return (
        _split(entry, 2 if isinstance(container, CommentedMap) else 0) if entry else ""
    )


def take_leading(container: object, owner: Owner) -> str:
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


def take_before(container: object, key: Key) -> str:
    """Remove and return the comment lines kept just before the entry at *key*."""
    entry: list[object] | None = (
        container.ca.items.get(key) if is_block(container) else None
    )
    if not entry:
        return ""
    lines = _text(entry[1])
    entry[1] = None
    return lines


def _text(tokens: object) -> str:
    return "".join(" " * t.column + t.value for t in _tokens(tokens))


def _split(slots: list[object], at: int) -> str:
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


def give_trailing(container: object, key: Key, lines: str) -> None:
    """Write *lines* after the entry at *key*, after any lines already there."""
    slot = _slot(container, key) if lines else None
    if slot is None:
        return
    node, at_key, at = slot
    entry: list[object] = node.ca.items.setdefault(at_key, [None, None, None, None])
    token = entry[at]
    if isinstance(token, CommentToken):
        token.value = token.value.removesuffix("\n") + "\n" + lines
    else:
        entry[at] = CommentToken("\n" + lines, CommentMark(0))


def give_leading(container: object, owner: Owner, lines: str) -> None:
    """Write *lines* before the first entry of *container*."""
    if not lines or not is_block(container):
        return
    places = _headers(container, owner)
    if not places:
        created: list[object] = [None, None]
        container.ca.comment = created
        places = [(created, 0)]
    slots, at = places[0]
    slots[at + 1] = [*_tokens(slots[at + 1]), CommentToken(lines, CommentMark(0))]


def _headers(container: object, owner: Owner) -> list[tuple[list[object], int]]:
    """Each place holding the comments before *container*'s first entry.

    A mapping that holds the container keeps them at its entry, and that copy is
    the one written; the container keeps another copy.
    """
    places: list[tuple[list[object], int]] = []
    if owner is not None and isinstance(owner[0], CommentedMap):
        entry: list[object] | None = owner[0].ca.items.get(owner[1])
        if entry is not None:
            places.append((entry, 2))
    if is_block(container) and container.ca.comment is not None:
        places.append((container.ca.comment, 0))
    return places


def _tokens(value: object) -> list[CommentToken]:
    return (
        [t for t in value if isinstance(t, CommentToken)]
        if isinstance(value, list)
        else []
    )
