from typing import TYPE_CHECKING, cast

import pytest
from layered_models import Mod, Seg, Settings, mod_json
from pydantic import MISSING, ValidationError
from pyvelo.core import (
    ConfigContext,
    Edge,
    Owned,
)
from pyvelo.core.layers import inner_adapter
from pyvelo.engine.views import value_of, view

if TYPE_CHECKING:
    from pyvelo.engine.json import Json


def _edge(**keys: object) -> Mod[Edge]:
    return Mod[Edge].model_validate(mod_json(**keys))


def _viewed(**keys: object) -> Mod[Edge]:
    return view(Mod[Edge], cast("Json", mod_json(**keys)), layer="edge")


def _segment(**keys: object) -> Seg[Edge]:
    raw = {"segment": {"segmentId": 0, "name": "Global Segment"}, **keys}
    return view(Seg[Edge], cast("Json", raw), layer="edge")


def test_by_presence_counts_false_zero_and_empty_as_local() -> None:
    e = _viewed(enabled=False, level=0, settings={})
    assert e.enabled.is_local
    assert e.enabled.local is False
    assert e.level.is_local
    assert e.level.local == 0
    assert e.settings.is_local
    assert value_of(e.settings.local) == Settings()
    for name in ("enabled", "level", "settings"):
        assert getattr(_viewed(**{name: None}), name).is_local is False
        assert getattr(_viewed(), name).is_local is False


def test_a_flag_decides_whether_a_stored_object_is_local() -> None:
    assert _segment(mapping={"override": True}).mapping.is_local
    assert not _segment(mapping={"override": False}).mapping.is_local
    assert not _segment(mapping={}).mapping.is_local
    assert _segment(mapping={"override": False}).mapping.local is MISSING
    assert not _segment().mapping.is_local


def test_an_owned_of_a_model_is_read_on_a_view() -> None:
    owned = _edge(settings={"a": 2}).settings
    with pytest.raises(TypeError, match=r"is_local.*view"):
        _ = owned.is_local
    with pytest.raises(TypeError, match=r"local.*view"):
        _ = owned.local


def test_an_owned_of_a_model_refuses_every_write() -> None:
    owned = _edge(settings={"a": 2}).settings
    for write in (
        lambda: owned.set_local(Settings()),
        owned.inherit,
        owned.localize,
    ):
        with pytest.raises(TypeError, match=r"draft.*edit"):
            write()
    assert owned.stored == Settings(a=2)


def test_the_inner_adapter_validates_the_type_inside_the_kind() -> None:
    adapter = inner_adapter(Mod[Edge], "settings")
    assert inner_adapter(Mod[Edge], "settings") is adapter
    assert adapter.validate_python({"a": 3}) == Settings(a=3)
    with pytest.raises(ValidationError):
        adapter.validate_python({"a": "x"})


def test_the_config_level_reaches_inside_owned() -> None:
    e = _edge(settings={"a": 2}).for_edge()
    assert e.settings.stored.config_context is ConfigContext.EDGE  # pyright: ignore[reportOptionalMemberAccess, reportUnknownMemberType, reportAttributeAccessIssue]


def test_an_owned_is_not_a_condition() -> None:
    owned = Owned(True)
    with pytest.raises(TypeError, match=r"\.local.*\.stored.*\.is_local"):
        bool(owned)
    with pytest.raises(TypeError):  # noqa: PT012  # the test is that an if statement on an Owned is refused
        if owned:
            pass


def test_an_owned_equals_only_an_owned() -> None:
    assert (Owned(True) == True) is False  # noqa: E712 (the == is what this checks)
    assert Owned(True) == Owned(True)
