from typing import get_args

from pyvelo.client.schemas.enterprise import AnyEnterpriseService
from pyvelo.core import VcoModel


def field_models(annotation: object) -> list[type[VcoModel]]:
    if isinstance(annotation, type) and issubclass(annotation, VcoModel):
        return [annotation]
    return [m for arg in get_args(annotation) for m in field_models(arg)]


def models_below(model_cls: type[VcoModel]) -> tuple[type[VcoModel], ...]:
    found: dict[type[VcoModel], None] = {}
    pending = [model_cls]
    while pending:
        current = pending.pop()
        if current not in found:
            found[current] = None
            for field_info in current.model_fields.values():
                pending.extend(field_models(field_info.annotation))
    return tuple(found)


def service_models() -> dict[type[VcoModel], None]:
    union = get_args(AnyEnterpriseService.__value__)[0]
    found: dict[type[VcoModel], None] = {}
    for service in get_args(union):
        found.update(dict.fromkeys(models_below(service)))
    return found
