import copy
from typing import Any

import pytest
from pyvelo.engine.annotations import DEAD_FIELD
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import Context, DocumentError
from pyvelo.engine.export import named
from pyvelo.engine.json import is_dict
from pyvelo.engine.places import Scope
from ui_bases import ui_profile

from .document_support import FIREWALL

SCOPE = Scope("profile", "firewall")


def _stored() -> dict[str, Any]:
    return {"services": copy.deepcopy(ui_profile()["firewall"]["services"])}


def test_a_restated_icmp_service_is_accepted_and_never_shown() -> None:
    stored = _stored()
    planned = plan_row("firewall", stored, copy.deepcopy(stored), Context(SCOPE))
    assert not planned.edits
    assert planned.payload == stored
    exported = named(FIREWALL, stored, SCOPE)
    assert is_dict(exported)
    assert "icmp" not in str(exported)


def test_a_changed_icmp_service_is_refused_as_dead() -> None:
    stored = _stored()
    document = copy.deepcopy(stored)
    document["services"]["icmp"]["enabled"] = True
    with pytest.raises(DocumentError) as raised:
        plan_row("firewall", stored, document, Context(SCOPE))
    assert raised.value.rule == "dead_field"
    assert raised.value.data["why"] == DEAD_FIELD
