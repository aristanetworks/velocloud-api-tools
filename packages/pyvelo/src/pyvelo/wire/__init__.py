"""Raw VCO data the bindings read."""

import json
from functools import cache
from importlib.resources import files

from pyvelo.core.json import Json, copy_json


@cache
def _parsed(name: str) -> Json:
    path = files(__name__).joinpath("templates", f"{name}.json")
    return json.loads(path.read_text(encoding="utf-8"))["template"]


def template(name: str) -> Json:
    """A fresh copy of the new-item template file *name*, parsed."""
    return copy_json(_parsed(name))
