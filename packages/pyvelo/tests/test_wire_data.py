import pytest
from pyvelo.core.json import is_dict
from pyvelo.wire import template
from pyvelo.wire.families import family_of


@pytest.mark.parametrize(
    "name",
    [
        "outbound_rule",
        "business_policy_rule",
        "bgp_neighbor",
        "bgp_v6_neighbor",
    ],
)
def test_template_ships_with_the_package(name: str) -> None:
    assert is_dict(template(name))


def test_family_of_a_known_model() -> None:
    assert family_of("edge6X0") == family_of("edge6x0")


def test_mutating_a_template_leaves_the_next_one_unchanged() -> None:
    first = template("bgp_neighbor")
    assert is_dict(first)
    first["mutated"] = True
    second = template("bgp_neighbor")
    assert is_dict(second)
    assert "mutated" not in second
