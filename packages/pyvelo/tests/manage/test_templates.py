import pytest
from pyvelo.core.json import Json, is_dict, is_list
from pyvelo.manage.bindings.put_helpers import segment_entry
from pyvelo.manage.snapshot import Module
from pyvelo.wire import TemplateName, template
from templates_at import REDACTED, TEMPLATES, captured, key_paths, root


def _items(stage: str, module: Module, rows: str) -> list[dict[str, Json]]:
    data = root(stage, "ut1-spoke", module)
    assert is_dict(data)
    found = segment_entry(data, "Global Segment", module)[rows]
    assert is_list(found)
    return [row for row in found if is_dict(row)]


def _values(value: Json) -> list[Json]:
    if is_dict(value):
        return [found for item in value.values() for found in _values(item)]
    if is_list(value):
        return [found for item in value for found in _values(item)]
    return [value]


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_each_template_is_its_captured_item(name: TemplateName) -> None:
    assert template(name) == captured(name)


@pytest.mark.parametrize("name", sorted(TEMPLATES))
def test_no_template_holds_a_redacted_value(name: TemplateName) -> None:
    assert REDACTED not in _values(template(name))


@pytest.mark.parametrize("name", ["pub-wireless", "priv-wired"])
def test_rule_template_has_the_ui_key_set(name: str) -> None:
    (rule,) = [
        r for r in _items("38-transport-groups", "QOS", "rules") if r["name"] == name
    ]
    assert key_paths(rule) == key_paths(template("business_policy_rule"))


def test_default_action_template_has_the_ui_key_set() -> None:
    defaults = _items("30-default-rules-saved", "QOS", "defaults")
    assert len(defaults) == 4
    for row in defaults:
        assert key_paths(row["action"]) == key_paths(template("default_rule_action"))
