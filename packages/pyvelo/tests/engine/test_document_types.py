import pytest
from pyvelo.engine.document import (
    AnyItem,
    DocumentError,
    address,
    configuration_documents,
    covers,
    matches,
    nest,
    parse_owned,
    under,
)
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.schema import MODULE_NAMES, MODULE_ROOTS

from .document_support import QOS


def test_nest_builds_the_document_outwards() -> None:
    path = Path(
        (FieldStep("segments"), ItemStep("Guest"), FieldStep("rules"), AtStep(2))
    )
    assert nest(path, {"name": "x"}) == {
        "segments": {"Guest": {"rules": {"#2": {"name": "x"}}}}
    }
    assert nest(Path(), {"a": 1}) == {"a": 1}


def test_an_address_parses_in_either_form() -> None:
    shown = address(QOS, "segments[Guest].rules[Web].rule_logical_id")
    wire = address(QOS, "segments[Guest].rules[Web].ruleLogicalId")
    assert shown == wire
    assert shown.steps[-1] == FieldStep("ruleLogicalId")
    with pytest.raises(DocumentError) as raised:
        address(QOS, "nonsense[[")
    assert raised.value.rule == "address"


def test_a_configuration_document_splits_by_module() -> None:
    split = configuration_documents({"business_policy": {}, "deviceSettings": {"a": 1}})
    assert split == {"QOS": {}, "deviceSettings": {"a": 1}}


def test_a_module_named_twice_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        configuration_documents({"business_policy": {}, "QOS": {}})
    assert raised.value.rule == "duplicate"


def test_an_unknown_module_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        configuration_documents({"bogus": {}})
    assert (raised.value.rule, raised.value.path) == (
        "unknown_key",
        Path((FieldStep("bogus"),)),
    )


def test_a_module_that_is_not_an_object_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        configuration_documents({"QOS": []})
    assert raised.value.rule == "not_json"


def test_module_names_cover_the_module_roots() -> None:
    assert set(MODULE_NAMES.values()) == set(MODULE_ROOTS)
    assert MODULE_NAMES["business_policy"] == "QOS"


def test_an_owned_pattern_matches_any_item() -> None:
    pattern = parse_owned("segments[*].rules", QOS)
    assert isinstance(pattern.steps[1], AnyItem)
    assert matches(
        pattern, Path((FieldStep("segments"), ItemStep("Guest"), FieldStep("rules")))
    )
    assert matches(
        pattern, Path((FieldStep("segments"), AtStep(3), FieldStep("rules")))
    )
    assert covers(
        pattern,
        Path((FieldStep("segments"), AtStep(0), FieldStep("rules"), ItemStep("Web"))),
    )
    assert under(Path((FieldStep("segments"),)), pattern)


def test_a_written_position_stays_a_position() -> None:
    pattern = parse_owned("segments[#0].rules", QOS)
    assert pattern.steps[1] == AtStep(0)


def test_an_owned_pattern_must_end_at_a_list() -> None:
    with pytest.raises(DocumentError) as raised:
        parse_owned("segments[*].segment", QOS)
    assert raised.value.rule == "owns_place"


def test_a_star_inside_a_quoted_key_is_not_a_wildcard() -> None:
    pattern = parse_owned('segments["[*]"].rules', QOS)
    assert pattern.steps[1] == ItemStep("[*]")
