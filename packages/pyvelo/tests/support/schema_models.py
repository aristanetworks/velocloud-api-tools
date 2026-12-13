"""The model classes the enterprise services hold."""

from typing import get_args

from pyvelo.client.schemas.enterprise import AnyEnterpriseService
from pyvelo.core import VcoModel
from pyvelo.core.base import field_models


def models_below(model_cls: type[VcoModel]) -> tuple[type[VcoModel], ...]:
    found: dict[type[VcoModel], None] = {}
    pending = [model_cls]
    while pending:
        current = pending.pop()
        if current not in found:
            found[current] = None
            for field_info in current.model_fields.values():
                pending.extend(field_models(field_info))
    return tuple(found)


def service_models() -> dict[type[VcoModel], None]:
    """Every model class an enterprise service of any type can hold."""
    union = get_args(AnyEnterpriseService.__value__)[0]
    found: dict[type[VcoModel], None] = {}
    for service in get_args(union):
        found.update(dict.fromkeys(models_below(service)))
    return found
