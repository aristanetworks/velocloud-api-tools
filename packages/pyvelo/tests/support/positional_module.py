import contextlib
import sys
from collections.abc import Generator, Sequence
from typing import Annotated, Final

import pytest
from pydantic import Field
from pyvelo.core import Positional, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import annotations as rules
from pyvelo.engine import jobs, requires
from pyvelo.engine.json import Json
from pyvelo.engine.schema import MODULE_ROOTS

SHIFTED: Final = "shifted"
NONE: Final = -1


class ShiftedVlan(VcoModel):
    vlan_id: int


class ShiftedItem(VcoModel):
    name: str
    vlan_id: Annotated[int, rules.RefersTo("vlan", none=(NONE,))] = NONE


class ShiftedData(VcoModel):
    vlans: Annotated[
        list[ShiftedVlan], KeyField("vlan_id"), rules.Provides("vlan", key="vlan_id")
    ] = Field(default_factory=list)
    items: Annotated[list[ShiftedItem], Positional()] = Field(default_factory=list)


def shifted(*items: tuple[str, int], vlans: Sequence[int] = (10, 20)) -> Json:
    return {
        "vlans": [{"vlanId": vlan} for vlan in vlans],
        "items": [{"name": name, "vlanId": vlan} for name, vlan in items],
    }


@contextlib.contextmanager
def with_shifted_module() -> Generator[None]:
    roots = {**MODULE_ROOTS, SHIFTED: ShiftedData}
    with pytest.MonkeyPatch.context() as patch:
        for module in list(sys.modules.values()):
            if getattr(module, "MODULE_ROOTS", None) is MODULE_ROOTS:
                patch.setattr(module, "MODULE_ROOTS", roots)
        patch.setattr(requires, "_ORDER", tuple(roots))
        jobs.root_of.cache_clear()
        try:
            yield
        finally:
            jobs.root_of.cache_clear()
