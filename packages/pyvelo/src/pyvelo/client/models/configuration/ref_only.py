"""Filling the ``RefOnly`` fields of a module's data from the refs read with it.

A ``RefOnly`` field stands for a value that only a ref row says. This module does
not know modules: ``pyvelo.client.schemas`` imports it to fill the fields as a
module is validated.
"""

import functools
import uuid
from dataclasses import dataclass
from typing import Final

from pydantic import MISSING
from pydantic.fields import FieldInfo

from pyvelo.core import VcoModel
from pyvelo.core.base import VcoModelBase, can_hold_field, walk_fields
from pyvelo.core.fields import get_ref_only
from pyvelo.core.narrowing import is_dict, is_list

_SEGMENT_REF: Final = "deviceSettings:segment"
"""The ref name of a profile device settings segment's row."""


@dataclass(frozen=True)
class _SegmentRef:
    """A segment entry's descriptor: what a ref row is matched to it by."""

    segment_id: int | None
    logical_id: uuid.UUID | None


def _as_uuid(value: object) -> uuid.UUID | None:
    """*value* as a ``UUID`` when it is one or is text that parses as one."""
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        try:
            return uuid.UUID(value)
        except ValueError:
            return None
    return None


def _segment_of(item: object) -> _SegmentRef | None:
    """The segment an item of ``segments`` stands for, or ``None`` when it has none."""
    metadata: object = getattr(item, "segment", None)
    if metadata is None or metadata is MISSING:
        return None
    segment_id: object = getattr(metadata, "segment_id", None)
    return _SegmentRef(
        segment_id if isinstance(segment_id, int) else None,
        _as_uuid(getattr(metadata, "segment_logical_id", None)),
    )


def _is_ref_only(field_info: FieldInfo) -> bool:
    return get_ref_only(field_info) is not None


@functools.cache
def _can_hold_ref_only(model_cls: type[VcoModelBase]) -> bool:
    """Whether a model of *model_cls* can hold a ``RefOnly`` field, at any depth."""
    return can_hold_field(model_cls, _is_ref_only)


def _ref_name(model: VcoModelBase, fallback: str | None) -> str | None:
    """The ref name of a field of *model*: the ``ref`` it holds, else *fallback*."""
    if "ref" in type(model).model_fields:
        stub: object = getattr(model, "ref", None)
        if isinstance(stub, str) and stub:
            return stub
    return fallback


def _rows_named(raw_refs: object, name: str) -> list[dict[object, object]]:
    """The rows of ref *name* in *raw_refs*, each as a ``dict``.

    The ref holds a bare object or a list.
    """
    if not is_dict(raw_refs):
        return []
    held = raw_refs.get(name)
    if is_list(held):
        return [row for row in held if is_dict(row)]
    return [held] if is_dict(held) else []


def _segment_object_ids(raw_refs: object) -> dict[int, int]:
    """``data.segmentId`` to ``enterpriseObjectId``, of the segment rows."""
    found: dict[int, int] = {}
    for row in _rows_named(raw_refs, _SEGMENT_REF):
        data = row.get("data")
        segment_id = data.get("segmentId") if is_dict(data) else None
        object_id = row.get("enterpriseObjectId")
        if isinstance(segment_id, int) and isinstance(object_id, int):
            found[segment_id] = object_id
    return found


def _row_is_of_segment(
    row: dict[object, object], segment: _SegmentRef | None, object_ids: dict[int, int]
) -> bool:
    """Whether *row* is a row of *segment*; ``None`` is a row with no segment."""
    segment_object = row.get("segmentObjectId")
    if segment is None:
        return segment_object is None
    for segment_id, object_id in object_ids.items():
        if object_id == segment_object:
            return segment_id == segment.segment_id
    logical_id = _as_uuid(row.get("segmentLogicalId"))
    return logical_id is not None and logical_id == segment.logical_id


def fill_ref_only(data: VcoModel, raw_refs: object) -> None:
    """Set each ``RefOnly`` field of *data* from the row of its name.

    The row is the one of the field's segment.

    The row's segment is found by its ``segmentObjectId`` among the module's
    own ``deviceSettings:segment`` rows, and failing that by its
    ``segmentLogicalId`` against the segment entry's. A field outside any
    segment takes a row with no ``segmentObjectId``. The value is the row's
    ``logicalId`` as a ``UUID``: ``None`` when no row matches, the first in
    read order when several do.

    The field is set without the hook of assignment, so the stub's ``ref`` is
    never written (an effective-style stub such as ``"backupProvider": {}``
    stays as read), and without ``model_fields_set``: a fill is not an edit.
    """
    object_ids = _segment_object_ids(raw_refs)
    for site in walk_fields(data, holds=_can_hold_ref_only, fields=_is_ref_only):
        ref_only = get_ref_only(site.field_info)
        if ref_only is None:
            continue
        name = _ref_name(site.model, ref_only.default)
        segment = None if site.segment is None else _segment_of(site.segment)
        found: uuid.UUID | None = None
        for row in () if name is None else _rows_named(raw_refs, name):
            logical_id = _as_uuid(row.get("logicalId"))
            if logical_id is not None and _row_is_of_segment(row, segment, object_ids):
                found = logical_id
                break
        object.__setattr__(site.model, site.name, found)
