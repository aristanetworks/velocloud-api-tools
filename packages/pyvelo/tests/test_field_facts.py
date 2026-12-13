import pytest
from pyvelo.core import VcoModel, wire_name


class Root(VcoModel):
    by_name: dict[str, int]


def test_wire_name_is_the_key_a_field_is_written_under() -> None:
    assert wire_name(Root, "by_name") == "byName"
    with pytest.raises(ValueError, match="Root has no field 'nope'"):
        _ = wire_name(Root, "nope")
