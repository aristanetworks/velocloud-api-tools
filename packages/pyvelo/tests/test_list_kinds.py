from collections import Counter
from collections.abc import Iterator
from typing import get_args, get_origin

from pyvelo.client.models.configuration.control_plane.root import ControlPlaneData
from pyvelo.client.models.configuration.device_settings.root import DeviceSettingsData
from pyvelo.client.models.configuration.firewall.root import FirewallData
from pyvelo.client.models.configuration.qos.root import QosData
from pyvelo.client.models.configuration.wan.root import WanData
from pyvelo.core import KeySpec, VcoModel, field_kind, union_members, unwrap_annotated
from pyvelo.core.base import ListKind, list_kind
from pyvelo.core.fields import get_key_spec
from pyvelo.core.layers import Edge

from .patch_models import Root

ROOTS = (
    FirewallData[Edge],
    QosData[Edge],
    DeviceSettingsData,
    WanData,
    ControlPlaneData,
)


def _models_in(annotation: object) -> Iterator[type[VcoModel]]:
    """Every model class named anywhere inside an annotation."""
    if isinstance(annotation, type) and issubclass(annotation, VcoModel):
        yield annotation
    for arg in get_args(annotation):
        yield from _models_in(arg)


def walk(roots: tuple[type[VcoModel], ...]) -> dict[str, ListKind]:
    """Map ``"Class.field"`` to its kind for every list or map field.

    The fields are those reachable from *roots*.

    Reachable means through sub-model fields, list elements, union members and
    the values of maps of models; each class is visited once.
    """
    kinds: dict[str, ListKind] = {}
    seen: set[type[VcoModel]] = set()
    todo = list(roots)
    while todo:
        cls = todo.pop()
        if cls in seen:
            continue
        seen.add(cls)
        for name, fi in cls.model_fields.items():
            if (kind := list_kind(fi)) is not None:
                kinds[f"{cls.__name__}.{name}"] = kind
            todo.extend(_models_in(fi.annotation))
    return kinds


def keyed_fields(
    roots: tuple[type[VcoModel], ...],
) -> Iterator[tuple[str, KeySpec, type[VcoModel]]]:
    """Yield each keyed field name and specification for every list item class."""
    seen: set[type[VcoModel]] = set()
    todo = list(roots)
    while todo:
        cls = todo.pop()
        if cls in seen:
            continue
        seen.add(cls)
        for name, fi in cls.model_fields.items():
            if (spec := get_key_spec(fi)) is not None:
                field_name = f"{cls.__name__}.{name}"
                held = unwrap_annotated(field_kind(fi).inner_type)
                items = dict.fromkeys(
                    item
                    for arm in union_members(held)
                    if get_origin(unwrap_annotated(arm)) is list
                    for item in _models_in(arm)
                )
                assert items, field_name
                for item in items:
                    yield field_name, spec, item
            todo.extend(_models_in(fi.annotation))


def resolves(model: type[VcoModel], path: str) -> bool:
    """Whether the dotted *path* of python field names names a field of *model*."""
    *parents, leaf = path.split(".")
    for part in parents:
        fi = model.model_fields.get(part)
        sub = None if fi is None else next(_models_in(fi.annotation), None)
        if sub is None:
            return False
        model = sub
    return leaf in model.model_fields


def test_kind_of_each_synthetic_field() -> None:
    kinds = {name: list_kind(fi) for name, fi in Root.model_fields.items()}
    assert kinds["rules"] == "keyed"
    assert kinds["ports"] == kinds["names"] == "value"
    assert kinds["seq"] == "positional"
    assert kinds["hops"] == kinds["hops_safe"] == "undeclared"
    assert kinds["blobs"] == "untyped"
    assert kinds["by_name"] == "map"
    assert kinds["labels"] is None
    assert kinds["count"] is None


def test_every_key_path_names_a_field() -> None:
    for name, spec, item in keyed_fields(ROOTS):
        for path in (*spec.paths, spec.alt, spec.label):
            if path is not None:
                assert resolves(item, path) or path in spec.optional, f"{name}: {path}"


def test_list_counts() -> None:
    assert Counter(walk(ROOTS).values()) == {
        "keyed": 79,
        "value": 26,
        "positional": 13,
        "untyped": 4,
        "map": 2,
    }
