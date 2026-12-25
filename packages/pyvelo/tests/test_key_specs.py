import json
from typing import Annotated

import pytest
from pydantic import Field, ValidationError
from pyvelo.client.models.configuration.device_settings.segment import (
    StaticRoute,
)
from pyvelo.core import (
    KeyField,
    KeySpec,
    VcoModel,
)
from pyvelo.core.fields import get_key_spec

from .list_models import Rule


def test_keyfield_needs_a_path() -> None:
    with pytest.raises(TypeError):
        _ = KeyField()


class Keyed(VcoModel):
    one: Annotated[list[Rule], KeyField("a")] = Field(default_factory=list)
    two: Annotated[list[Rule], KeyField("a", "b")] = Field(default_factory=list)
    alt: Annotated[list[Rule], KeyField("a", alt="i", label="n")] = Field(
        default_factory=list
    )
    none: list[Rule] = Field(default_factory=list)


def test_key_spec() -> None:
    fields = Keyed.model_fields
    assert get_key_spec(fields["one"]) == KeySpec(("a",))
    two_spec = get_key_spec(fields["two"])
    assert two_spec is not None
    assert two_spec.paths == ("a", "b")
    alt_spec = get_key_spec(fields["alt"])
    assert alt_spec is not None
    assert alt_spec.alt == "i"
    assert alt_spec.label == "n"
    assert get_key_spec(fields["none"]) is None


def static_route(destination: str, prefix: object) -> dict[str, object]:
    return {
        "destination": destination,
        "netmask": "255.255.255.0",
        "cidrPrefix": prefix,
        "gateway": "192.168.1.1",
        "wanInterface": "GE3",
    }


@pytest.mark.parametrize(
    ("given", "held"),
    [(24, "24"), ("24", "24"), ("024", "024"), (0, "0")],
    ids=["int", "text", "text-with-a-leading-zero", "zero"],
)
def test_a_static_routes_prefix_is_held_as_text(given: object, held: str) -> None:
    route = StaticRoute.model_validate(static_route("10.0.0.0", given))
    assert route.cidr_prefix == held
    assert type(route.cidr_prefix) is str
    json_route = StaticRoute.model_validate_json(
        json.dumps(static_route("10.0.0.0", given))
    )
    assert json_route.cidr_prefix == held


@pytest.mark.parametrize("given", [True, False, 24.0, None])
def test_a_static_routes_prefix_that_is_no_text_or_whole_number_is_refused(
    given: object,
) -> None:
    with pytest.raises(ValidationError):
        _ = StaticRoute.model_validate(static_route("10.0.0.0", given))
