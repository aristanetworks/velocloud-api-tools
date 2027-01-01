"""The profile requests: list an enterprise's profiles, create one, and read one.

``CreateProfile`` is sent as ``configuration/cloneEnterpriseTemplate``.
"""

from typing import Annotated

from pydantic import MISSING, Field

from pyvelo.client.enums.profiles import (
    GetEnterpriseConfigurationsWith,
)
from pyvelo.core import (
    Alias,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
)


class GetEnterpriseConfigurations(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    with_: Annotated[list[GetEnterpriseConfigurationsWith] | MISSING, Alias("with")] = (
        MISSING
    )


class CreateProfile(VcoRequest):
    enterprise_id: OptionalEnterpriseId = Field(default=MISSING)
    name: str
    description: str | MISSING = Field(default=MISSING)


class CreateProfileResult(VcoModel):
    id_: Annotated[int, Alias("id")]
