"""The display defaults that the packaged template of an untouched profile gives.

``new_segment_templates.json`` ships beside this module. Under ``module`` it holds
what an untouched profile stores at the keys of a module that belong to no segment.
"""

import copy
import json
from collections.abc import Callable
from functools import cache
from importlib.resources import files
from typing import Any, Final

from pyvelo.core.model import VcoModel

_TEMPLATE_RESOURCE: Final = "new_segment_templates.json"

# A module's name on the wire, and its key in the template file.
_TEMPLATE_KEYS: Final = {
    "QOS": "qos",
    "firewall": "firewall",
}


@cache
def _template() -> dict[str, Any]:
    """The parsed template file, read once. Callers copy what they take from it."""
    text = files(__package__).joinpath(_TEMPLATE_RESOURCE).read_text(encoding="utf-8")
    return json.loads(text)


def module_template_value(module_name: str, key: str) -> object:
    """A deep copy of the template's value at *key*.

    The key is of the module-level part of *module_name*.

    *module_name* is a module's name on the wire (``"QOS"`` or ``"firewall"``)
    and *key* a raw key of its ``data``, as the file spells it
    (``"statefulFirewallSettings"``, ``"syslog_forwarding"``). This is what an
    untouched profile holds at a key of the module that belongs to no segment,
    and so what a layer that does not store the key displays. A key the file
    lacks raises ``KeyError``; a module name with no template ``ValueError``.
    """
    template_key = _TEMPLATE_KEYS.get(module_name)
    if template_key is None:
        raise ValueError(
            f"A module has a template for {', '.join(map(repr, _TEMPLATE_KEYS))} "
            f"only, not for {module_name!r}."
        )
    module: dict[str, Any] = _template()[template_key].get("module", {})
    return copy.deepcopy(module[key])


def template_default[M: VcoModel](
    model: type[M], module_name: str, key: str
) -> Callable[[], M]:
    """A factory of the display default of *key* of *module_name*.

    The default is the template's value, read as *model*.

    It is the ``Default(factory=...)`` of an ``Inheritable`` field whose value
    an untouched profile holds as the template has it
    (:func:`module_template_value`).
    """

    def make() -> M:
        return model.model_validate(module_template_value(module_name, key))

    return make
