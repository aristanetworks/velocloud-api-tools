"""Raw VCO data the bindings read."""

import json
from functools import cache
from importlib.resources import files

from pyvelo.core.json import Json


def template_text(name: str) -> str:
    return (
        files(__name__)
        .joinpath("templates", f"{name}.json")
        .read_text(encoding="utf-8")
    )


@cache
def template(name: str) -> Json:
    return json.loads(template_text(name))
