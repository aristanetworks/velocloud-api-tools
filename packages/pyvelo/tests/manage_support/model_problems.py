from collections.abc import Mapping

import pytest
from pydantic import BaseModel, ValidationError
from pyvelo.manage.load import validation_problems


def problems(model: type[BaseModel], data: Mapping[str, object]) -> list[str]:
    with pytest.raises(ValidationError) as caught:
        model.model_validate(data)
    return [str(problem) for problem in validation_problems(caught.value, None, model)]
