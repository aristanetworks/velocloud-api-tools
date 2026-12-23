from importlib.resources import files
from typing import get_args

import pytest
from pyvelo.core.json import is_dict
from pyvelo.wire import TemplateName, template
from pyvelo.wire.families import family_of
from templates_at import TEMPLATES


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_template_ships_with_the_package(name: TemplateName) -> None:
    assert template(name) is not None


def test_family_of_a_known_model() -> None:
    assert family_of("edge6X0") == family_of("edge6x0")


def test_mutating_a_template_leaves_the_next_one_unchanged() -> None:
    first = template("bgp_neighbor")
    assert is_dict(first)
    first["mutated"] = True
    second = template("bgp_neighbor")
    assert is_dict(second)
    assert "mutated" not in second


def test_template_names_are_the_template_files() -> None:
    stems = {
        p.name.removesuffix(".json")
        for p in files("pyvelo.wire").joinpath("templates").iterdir()
    }
    assert set(get_args(TemplateName.__value__)) == stems
