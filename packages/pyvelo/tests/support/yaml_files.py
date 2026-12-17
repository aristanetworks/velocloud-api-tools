from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel
from pyvelo.config.flatten import FieldPath
from pyvelo.config.yaml_write import (
    Replacement,
    checked_text,
    read_written,
    replace_files,
)
from pyvelo.core.json import Value


def write_yaml(
    file: Path, model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> None:
    text = checked_text(read_written(file), model, edits)
    replace_files([Replacement(file, text, file)])
