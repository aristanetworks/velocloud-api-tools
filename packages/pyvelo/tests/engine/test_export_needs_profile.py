from typing import Final

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.engine import layers
from pyvelo.engine.document import (
    Context,
    DocumentError,
    plan_edits,
    read_document,
)
from pyvelo.engine.export import Internal, named
from pyvelo.engine.json import is_dict
from pyvelo.engine.places import Scope
from pyvelo.engine.records import EXPORT_NEEDS_PROFILE
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

from .test_item_default_rule import routed_case

DS: Final = schema_of(DeviceSettingsData)
EDGE: Final = Scope("edge", "deviceSettings")
PROFILE: Final = Scope("profile", "deviceSettings")


def test_an_edge_export_without_its_profile_is_refused() -> None:
    case = routed_case()
    with pytest.raises(DocumentError) as raised:
        named(DS, case.stored, EDGE)
    assert raised.value.rule == "profile_needed"
    assert raised.value.data["why"] == EXPORT_NEEDS_PROFILE


def test_an_edge_export_with_its_profile_reads_back_unchanged() -> None:
    case = routed_case()
    exported = named(DS, case.stored, EDGE, profile=case.profile)
    reading = read_document(
        DS, exported, case.stored, ctx=Context(EDGE, profile=case.profile)
    )
    assert plan_edits(DS, case.stored, reading, EDGE) == ()


def test_a_profile_export_needs_no_profile() -> None:
    case = routed_case()
    exported = named(DS, case.profile, PROFILE)
    assert is_dict(exported)
    assert exported["_form"] == "complete"


def test_an_edge_export_with_internal_and_no_profile_is_refused() -> None:
    case = routed_case()
    with pytest.raises(DocumentError) as raised:
        named(DS, case.stored, EDGE, internal=Internal(frozenset()))
    assert raised.value.rule == "profile_needed"
    assert raised.value.data["why"] == EXPORT_NEEDS_PROFILE


@pytest.mark.parametrize("module", sorted(MODULE_ROOTS))
def test_only_modules_with_inheriting_fields_need_the_profile_at_the_edge(
    module: str,
) -> None:
    root = schema_of(MODULE_ROOTS[module])
    needs = module in {"deviceSettings", "QOS", "firewall"}
    assert layers.inherits_below(root) is needs
    if not needs:
        exported = named(root, {}, Scope("edge", module))
        assert is_dict(exported)
        assert exported["_form"] == "complete"
