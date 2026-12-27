from typing import Annotated

import pytest
from pydantic import MISSING
from pyvelo.core import Alias, NoneIsFalse, VcoModel


class Server(VcoModel):
    type_: Annotated[str, Alias("type")] = "Radius"
    dh_group: Annotated[int | MISSING, Alias("DHGroup")] = MISSING
    unique_macs: Annotated[bool, Alias("vmacoverride"), NoneIsFalse] = True


class NamedServer(Server):
    name: str = ""


@pytest.mark.parametrize("model", [Server, NamedServer])
def test_an_aliased_field_is_read_by_either_name_and_dumped_by_the_vcos(
    model: type[Server],
) -> None:
    stored = {"type": "LDAP", "DHGroup": 14}
    read = model.model_validate(stored)
    assert (read.type_, read.dh_group) == ("LDAP", 14)
    assert model(type_="LDAP", dh_group=14) == read
    assert read.model_dump(exclude_unset=True) == stored
    assert model().dh_group is MISSING


def test_an_alias_works_beside_an_input_conversion() -> None:
    assert Server.model_validate({"vmacoverride": None}).unique_macs is False
