"""Raw VCO data the bindings read."""

import json
from functools import cache
from importlib.resources import files

from pyvelo.core.json import Json, copy_json


def template_text(name: str) -> str:
    """The text of the new-item template file *name*."""
    return (
        files(__name__)
        .joinpath("templates", f"{name}.json")
        .read_text(encoding="utf-8")
    )


@cache
def _parsed(name: str) -> Json:
    return json.loads(template_text(name))


def template(name: str) -> Json:
    """A fresh copy of the new-item template file *name*, parsed."""
    return copy_json(_parsed(name))
