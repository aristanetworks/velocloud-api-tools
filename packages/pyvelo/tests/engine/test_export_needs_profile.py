from typing import Final

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.engine import layers
from pyvelo.engine.document import (
    Context,
    DocumentError,
    plan_edits,
    read_document,
)
from pyvelo.engine.export import named
from pyvelo.engine.places import Scope
from pyvelo.engine.records import EXPORT_NEEDS_PROFILE
from pyvelo.engine.schema import schema_of

from .test_item_default_rule import _routed_case

DS: Final = schema_of(DeviceSettingsData)
EDGE: Final = Scope("edge", "deviceSettings")
PROFILE: Final = Scope("profile", "deviceSettings")


def test_an_edge_export_without_its_profile_is_refused() -> None:
    case = _routed_case()
    with pytest.raises(DocumentError) as raised:
        named(DS, case.stored, EDGE)
    assert raised.value.rule == "profile_needed"
    assert raised.value.data["why"] == EXPORT_NEEDS_PROFILE


def test_an_edge_export_with_its_profile_reads_back_unchanged() -> None:
    case = _routed_case()
    exported = named(DS, case.stored, EDGE, profile=case.profile)
    reading = read_document(
        DS, exported, case.stored, ctx=Context(EDGE, profile=case.profile)
    )
    assert plan_edits(DS, case.stored, reading, EDGE) == ()


def test_a_profile_export_needs_no_profile() -> None:
    case = _routed_case()
    assert named(DS, case.profile, PROFILE)["_form"] == "complete"


@pytest.mark.parametrize("module", [DeviceSettingsData, QosData])
def test_a_module_with_flagged_list_items_inherits_below(module: type) -> None:
    assert layers.inherits_below(schema_of(module))
