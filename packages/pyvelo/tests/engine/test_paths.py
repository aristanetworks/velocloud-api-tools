import ast
from pathlib import Path as FilePath

import pytest
import pyvelo.engine.paths
from hypothesis import find, given, settings
from hypothesis import strategies as st
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.common import DhcpServerOption
from pyvelo.core import VcoModel
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    PathError,
    parse,
    render,
)
from pyvelo.engine.schema import ROOTS, Object, schema_of
from pyvelo.engine.text import KeyScalar

from .strategies import key_scalars, paths

QOS = schema_of(QosData)
DEVICE = schema_of(DeviceSettingsData)
RULE_ID = Path(
    (
        FieldStep("segments"),
        ItemStep("Guest"),
        FieldStep("rules"),
        ItemStep("Web"),
        FieldStep("ruleLogicalId"),
    )
)


STATIC_ROUTES = Path(
    (
        FieldStep("segments"),
        ItemStep("Global Segment"),
        FieldStep("routes"),
        FieldStep("static"),
    )
)


class IntMapped(VcoModel):
    by_number: dict[int, str]
    by_name: dict[str, str]


INT_MAPPED = schema_of(IntMapped)
DHCP_OPTION = schema_of(DhcpServerOption)


def test_paths_import_only_text_and_schema() -> None:
    tree = ast.parse(FilePath(pyvelo.engine.paths.__file__).read_text())
    imported = {
        node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
    }
    assert {name for name in imported if name.startswith("pyvelo")} == {
        "pyvelo.engine.schema",
        "pyvelo.engine.text",
    }


def test_a_qos_rule_id_in_both_forms() -> None:
    assert render(RULE_ID, QOS, "shown") == "segments[Guest].rules[Web].rule_logical_id"
    assert render(RULE_ID, QOS, "wire") == "segments[Guest].rules[Web].ruleLogicalId"
    assert parse("segments[Guest].rules[Web].rule_logical_id", QOS, "shown") == RULE_ID
    assert parse("segments[Guest].rules[Web].ruleLogicalId", QOS, "wire") == RULE_ID


def test_each_form_reads_only_its_own_names() -> None:
    with pytest.raises(PathError):
        parse("segments[Guest].rules[Web].ruleLogicalId", QOS, "shown")
    with pytest.raises(PathError):
        parse("segments[Guest].rules[Web].rule_logical_id", QOS, "wire")


def test_a_static_route_by_its_composite_key() -> None:
    text = 'segments["Global Segment"].routes.static["10.0.0.0","24","192.168.1.1",GE3]'
    path = parse(text, DEVICE, "shown")
    assert path.steps[-1] == ItemStep(("10.0.0.0", "24", "192.168.1.1", "GE3"))
    assert render(path, DEVICE, "shown") == text


def test_keys_that_need_quoting_round_trip() -> None:
    for key in ["a b", 'a,"b]', "", "Grüße", "10", "true", "1e3"]:
        path = Path((FieldStep("segments"), ItemStep(key)))
        assert parse(render(path, QOS), QOS) == path


def test_boolean_and_integer_keys_differ() -> None:
    assert ItemStep(key=True) != ItemStep(1)
    assert ItemStep((1, "a")) != ItemStep((True, "a"))
    root = schema_of(QosData)
    assert render(Path((FieldStep("segments"), ItemStep(key=True))), root) != render(
        Path((FieldStep("segments"), ItemStep(1))), root
    )


def test_item_steps_compare_each_key_part_with_its_type() -> None:
    assert ItemStep(1) != ItemStep(1.0)
    assert ItemStep((1, 2.0)) != ItemStep((1, 2))
    assert ItemStep(1) == ItemStep(1)
    assert hash(ItemStep((1, "a"))) == hash(ItemStep((1, "a")))
    assert len({ItemStep(key=True), ItemStep(1), ItemStep(1.0)}) == 3
    assert ItemStep(1) != AtStep(1)


@given(key_scalars())
def test_a_scalar_key_reads_back_as_the_same_step(key: KeyScalar) -> None:
    path = Path((FieldStep("segments"), ItemStep(key)))
    assert parse(render(path, QOS), QOS) == path


@given(st.tuples(key_scalars(), key_scalars(), key_scalars(), key_scalars()))
def test_a_composite_key_reads_back_as_the_same_step(
    key: tuple[KeyScalar, ...],
) -> None:
    path = Path((*STATIC_ROUTES.steps, ItemStep(key)))
    assert parse(render(path, DEVICE), DEVICE) == path


def test_a_path_that_leaves_the_schema_is_refused() -> None:
    for text in [
        "segments[Guest].nope",
        "segments[a,b]",
        "segments[Guest].rules[Web].name.x",
        "segments.rules",
    ]:
        with pytest.raises(PathError):
            parse(text, QOS)


def test_a_refusal_names_the_text_the_token_and_the_place() -> None:
    with pytest.raises(PathError) as caught:
        parse("segments[Guest].nope", QOS)
    error = caught.value
    assert error.text == "segments[Guest].nope"
    assert error.index == 2
    assert "segments[Guest]" in error.reason
    assert "nope" in error.reason
    assert "QosSegment" in error.reason


def test_malformed_text_is_a_path_error_without_an_index() -> None:
    with pytest.raises(PathError) as caught:
        parse("segments[", QOS)
    assert caught.value.index is None
    assert caught.value.text == "segments["
    assert isinstance(caught.value, ValueError)


def test_a_key_with_the_wrong_number_of_parts_is_refused() -> None:
    with pytest.raises(PathError, match="4 parts"):
        parse("segments[Global].routes.static[a,b]", DEVICE)
    with pytest.raises(PathError):
        render(Path((FieldStep("segments"), ItemStep(("a", "b")))), QOS)
    with pytest.raises(PathError):
        render(Path((FieldStep("segments"), ItemStep(()))), QOS)


def test_a_step_the_schema_does_not_take_is_refused_on_render() -> None:
    for steps in [
        (FieldStep("nope"),),
        (FieldStep("segments"), FieldStep("rules")),
        (FieldStep("segments"), AtStep(-1)),
        (FieldStep("segments"), EntryStep("a")),
        (EntryStep("segments"),),
        (ItemStep("a"),),
    ]:
        with pytest.raises(PathError) as caught:
            render(Path(steps), QOS)
        assert caught.value.index is not None


def test_render_refuses_a_shown_name_as_a_wire_step() -> None:
    steps = (
        FieldStep("segments"),
        ItemStep("a"),
        FieldStep("rules"),
        ItemStep("b"),
    )
    with pytest.raises(PathError):
        render(Path((*steps, FieldStep("rule_logical_id"))), QOS)
    assert render(Path((*steps, FieldStep("ruleLogicalId"))), QOS)


def test_positions_on_lists_and_scalars() -> None:
    path = parse("segments[#2].rules[#0]", QOS)
    assert path.steps[1] == AtStep(2)
    assert render(path, QOS) == "segments[#2].rules[#0]"
    with pytest.raises(PathError):
        parse("segments[Guest].rules[Web].name[#0]", QOS)


def test_map_entries_follow_the_key_type() -> None:
    path = parse('by_number."5"', INT_MAPPED)
    assert path.steps == (FieldStep("byNumber"), EntryStep(5))
    assert render(path, INT_MAPPED) == 'by_number."5"'


def test_a_text_map_key_stays_text() -> None:
    path = Path((FieldStep("byName"), EntryStep("5")))
    text = render(path, INT_MAPPED)
    assert parse(text, INT_MAPPED) == path


def test_an_int_map_refuses_other_keys() -> None:
    with pytest.raises(PathError):
        parse("by_number.abc", INT_MAPPED)
    with pytest.raises(PathError):
        render(Path((FieldStep("byNumber"), EntryStep("5"))), INT_MAPPED)
    with pytest.raises(PathError):
        render(Path((FieldStep("byNumber"), EntryStep(key=True))), INT_MAPPED)


def test_a_child_extends_a_path() -> None:
    assert Path().child(FieldStep("a")).child(AtStep(1)) == Path(
        (FieldStep("a"), AtStep(1))
    )


@settings(max_examples=500)
@given(
    st.sampled_from([schema_of(cls) for cls in ROOTS]).flatmap(
        lambda root: st.tuples(st.just(root), paths(root))
    )
)
def test_parse_reads_back_what_render_writes(case: tuple[Object, Path]) -> None:
    root, path = case
    for form in ("wire", "shown"):
        assert parse(render(path, root, form), root, form) == path


def test_a_bracket_at_a_union_reaches_its_list_variant() -> None:
    path = Path((FieldStep("value"), ItemStep("10.0.0.1")))
    for form in ("wire", "shown"):
        assert render(path, DHCP_OPTION, form) == 'value["10.0.0.1"]'
        assert parse(render(path, DHCP_OPTION, form), DHCP_OPTION, form) == path
    with pytest.raises(PathError):
        parse("value[a,b]", DHCP_OPTION)
    with pytest.raises(PathError):
        render(Path((FieldStep("value"), ItemStep(("a", "b")))), DHCP_OPTION)


def test_paths_reach_a_bracket_at_a_union() -> None:
    found = find(
        paths(DHCP_OPTION),
        lambda p: any(isinstance(step, ItemStep) for step in p.steps),
    )
    assert found.steps[0] == FieldStep("value")


@given(paths(DHCP_OPTION))
def test_a_union_with_a_list_variant_round_trips(path: Path) -> None:
    for form in ("wire", "shown"):
        assert parse(render(path, DHCP_OPTION, form), DHCP_OPTION, form) == path


@pytest.mark.parametrize("root", [QOS, DEVICE])
def test_paths_reach_depth_four_and_stay_within_the_depth_limit(root: Object) -> None:
    deep = find(paths(root), lambda p: len(p.steps) >= 4)
    assert len(deep.steps) >= 4

    @settings(max_examples=200)
    @given(paths(root, max_depth=3))
    def within(path: Path) -> None:
        assert len(path.steps) <= 3

    within()
