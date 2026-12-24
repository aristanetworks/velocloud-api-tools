"""Between an object's model and the nodes a draft edits it through.

Partly read: some settings could not be read, so the model refuses the object as it
is; only what the model refuses because of an edit is reported.
"""

from collections.abc import Mapping

from pydantic import BaseModel, ValidationError

from pyvelo.manage.draft.fields import DraftError, check_value, refusal
from pyvelo.manage.draft.nodes import Node, Section
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.load import validation_problems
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


def _problems(node: Section) -> list[str]:
    try:
        _ = node.model.model_validate(node.plain())
    except ValidationError as error:
        return [str(problem) for problem in validation_problems(error, None)]
    return []


def edited[M: BaseModel](node: Section, model: type[M]) -> M:
    """The settings of *node* as a *model*, which checks those that span several.

    What the model refuses only for want of a setting not read is let through.
    """
    if not node.partly_read:
        try:
            return model.model_validate(node.plain())
        except ValidationError as error:
            raise refusal(node.name, error) from None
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
                field_adapter(section.model, name), node.plain(), node.where
            )
        )
    return parts


def _partly_built(node: Node) -> object:
    if isinstance(node, Section):
        return node.model.model_construct(None, **_parts(node))
    if node.kind.key is None:
        return tuple(_partly_built(item) for item in node.stated)
    return {item.name: _partly_built(item) for item in node.stated}
