import dataclasses
import importlib
import pkgutil
from collections.abc import Iterator, Mapping
from typing import Final

import pyvelo.frames
from pyvelo.core import identity
from pyvelo.frames.columns import Col
from pyvelo.frames.meta import ENTITY_KEYS, IDENTITY_ENTITY, PEER_KINDS

UNREFERENCED_LABELS: Final[Mapping[str, str]] = {
    "source_mac": "a device's MAC address; no entity is keyed by it",
}


def _columns_in(value: object) -> Iterator[Col]:
    if isinstance(value, Col):
        yield value
    elif isinstance(value, tuple | list):
        for item in value:  # pyright: ignore[reportUnknownVariableType]  # walking arbitrary module values
            yield from _columns_in(item)
    elif isinstance(value, Mapping):
        for item in value.values():  # pyright: ignore[reportUnknownVariableType]  # walking arbitrary module values
            yield from _columns_in(item)
    elif dataclasses.is_dataclass(value) and not isinstance(value, type):
        for field in dataclasses.fields(value):
            yield from _columns_in(getattr(value, field.name))


def _declared_columns() -> list[Col]:
    found: dict[int, Col] = {}
    for info in pkgutil.walk_packages(pyvelo.frames.__path__, "pyvelo.frames."):
        module = importlib.import_module(info.name)
        for value in vars(module).values():
            for col in _columns_in(value):
                found.setdefault(id(col), col)
    return list(found.values())


def test_walk_finds_the_declared_columns() -> None:
    names = {c.name for c in _declared_columns()}
    assert {"edge_id", "site_id", "edge_logical_id", "source_mac", "name"} <= names


def test_every_id_column_refers_to_an_entity() -> None:
    bare = [
        c.name
        for c in _declared_columns()
        if c.meta.role == "id" and c.meta.refers_to is None
    ]
    assert bare == []


def test_every_label_column_refers_to_an_entity_or_is_listed() -> None:
    bare = {
        c.name
        for c in _declared_columns()
        if c.meta.role == "label" and c.meta.refers_to is None
    }
    assert bare == UNREFERENCED_LABELS.keys()


def test_referring_columns_name_the_expected_entities() -> None:
    refers = {
        c.name: c.meta.refers_to
        for c in _declared_columns()
        if c.meta.role != "dimension"
    }
    assert refers["site_id"] == "site"
    assert refers["edge_id"] == "edge"
    assert refers["name"] == "edge"
    assert refers["peer_logical_id"] == "peer"
    assert refers["peer_name"] == "peer"
    assert refers["src_link_name"] == "link"
    assert refers["nsd_logical_id"] == "nsd"


def test_ids_and_labels_refer_only_to_entities_with_keys() -> None:
    for col in _declared_columns():
        if col.meta.refers_to is not None:
            assert col.meta.refers_to in ENTITY_KEYS, col.name


def test_identity_entities_are_identity_classes() -> None:
    for cls in IDENTITY_ENTITY:
        assert getattr(identity, cls.__name__) is cls
        assert cls.__name__.endswith("Identity")
    assert IDENTITY_ENTITY[identity.EdgeIdentity] == "edge"
    assert IDENTITY_ENTITY[identity.ProfileIdentity] == "profile"
    assert PEER_KINDS["peer"] == ("edge", "gateway")
