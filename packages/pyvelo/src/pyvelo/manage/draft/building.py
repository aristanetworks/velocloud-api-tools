"""Between an object's model and the nodes a draft edits it through.

Partly read: some settings could not be read, so the model refuses the object as it
is; only what the model refuses because of an edit is reported.
"""

from collections.abc import Mapping

from pydantic import BaseModel, ValidationError

from pyvelo.manage.draft.fields import (
    DraftError,
    check_value,
    code_text,
)
from pyvelo.manage.draft.nodes import Node, Section, section_at
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import field_problems
from pyvelo.manage.read import field_adapter


def object_node(
    label: str, value: BaseModel, unread: Mapping[FieldPath, str] | None = None
) -> Section:
    """The settings of *value*, an object that errors name as *label*."""
    node = Section(None, label, model=type(value))
    refresh(node, value, unread)
    return node


def refresh(
    node: Section, value: BaseModel, unread: Mapping[FieldPath, str] | None = None
) -> None:
    """Hold *value* in *node*, an object, less what *unread* says was not read."""
    node.fill(value)
    for path, reason in (unread or {}).items():
        if path:
            _mark_unread(node, path, reason)
        else:
            node.lose(reason)
    node.known = frozenset(_problems(node))


def _mark_unread(node: Node, path: FieldPath, reason: str) -> None:
    """Note *reason* on the last node *path* reaches, by the next name in it."""
    name, *rest = path
    below = (
        node.nodes.get(name)
        if isinstance(node, Section)
        else next((item for item in node.held if item.name == name), None)
    )
    if below is None or not rest:
        node.unread[name] = reason
    else:
        _mark_unread(below, tuple(rest), reason)


def _by_name(node: Node, path: FieldPath) -> FieldPath:
    """*path* with each item of a list by its name; a model names it by its place."""
    if not path:
        return ()
    name, *rest = path
    if isinstance(node, Section):
        below = node.nodes.get(name)
    else:
        below = next((item for item in node.held if item.name == name), None)
        if below is None and node.kind.key is None and name.isdigit():
            below = node.stated[int(name)] if int(name) < len(node.stated) else None
            name = name if below is None else below.name or name
    return (name, *(rest if below is None else _by_name(below, tuple(rest))))


def _texts(node: Section, error: ValidationError) -> list[str]:
    """Each problem in *error*, naming its setting as a draft's code writes it."""
    problems = (
        (_by_name(node, path), message)
        for path, message in field_problems(error, node.model)
    )
    return [
        f"{code_text(node.model, path)}: {message}" if path else message
        for path, message in problems
        if not _needs_unread(node, path)
    ]


def _needs_unread(node: Section, path: FieldPath) -> bool:
    """Whether what is wrong at *path* is only that a hub or port was not read.

    It is when the rule at *path* is right by itself; the plan checks it as stored.
    """
    match path:
        case ("segments", _, "business_policy" | "default_rules", _, *_, last):
            top = {"backhaul_hubs": section_at(node, path[:2]), "port": node}.get(last)
        case _:
            return False
    field = "vpn" if last == "backhaul_hubs" else "models"
    if top is None or not (field in top.unread or top.nodes[field].partly_read):
        return False
    return not _problems(section_at(node, path[:4]))


def _problems(node: Section) -> list[str]:
    """What the model refuses in *node*; nothing once it is lost, as no edit is let."""
    if node.lost is not None:
        return []
    try:
        _ = node.model.model_validate(node.plain())
    except ValidationError as error:
        return _texts(node, error)
    return []


def edited[M: BaseModel](node: Section, model: type[M]) -> M:
    """The settings of *node* as a *model*, which checks those that span several.

    What the model refuses only for want of a setting not read is let through.
    """
    if not node.partly_read:
        try:
            return model.model_validate(node.plain())
        except ValidationError as error:
            why = "; ".join(_texts(node, error))
            raise DraftError(f"{node.name}: {why}") from None
    if new := [p for p in _problems(node) if p not in node.known]:
        raise DraftError(f"{node.name}: {'; '.join(new)}")
    return model.model_construct(None, **_parts(node))


def unread_settings(value: BaseModel) -> tuple[str, ...]:
    """The settings of *value* it cannot do without that could not be read."""
    stated = dict(value)
    fields = type(value).model_fields.items()
    return tuple(n for n, info in fields if info.is_required() and n not in stated)


def _parts(section: Section) -> dict[str, object]:
    """The fields of *section*'s model, as built when some could not be read."""
    parts = dict(section.values)
    for name, node in section.nodes.items():
        parts[name] = (
            _partly_built(node)
            if node.on and node.partly_read
            else check_value(
                field_adapter(section.model, name),
                node.plain(),
                node.where,
                section.model.model_fields[name].annotation,
            )
        )
    return parts


def _partly_built(node: Node) -> object:
    if isinstance(node, Section):
        return node.model.model_construct(None, **_parts(node))
    if node.kind.key is None:
        return tuple(_partly_built(item) for item in node.stated)
    return {item.name: _partly_built(item) for item in node.stated}
