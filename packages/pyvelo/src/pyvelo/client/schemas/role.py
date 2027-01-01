"""The requests and results of the ``role/`` reads: roles and privileges."""

from typing import Annotated, Any

from pydantic import MISSING, RootModel, model_validator

from pyvelo.core import (
    Alias,
    OptionalEnterpriseId,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
)


class GetUserTypeRoles(VcoRequest):
    user_type: str = "ENTERPRISE"
    network_id: int | MISSING = MISSING


class RoleResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: str | None | MISSING = MISSING
    description: str | None | MISSING = MISSING
    user_type: str | None | MISSING = MISSING
    privileges: list[dict[str, Any]] | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    modified: VcoTimestamp | None | MISSING = MISSING


class GetRoleCustomizations(VcoRequest):
    enterprise_id: OptionalEnterpriseId = MISSING
    role_customization_level: str
    network_id: int | MISSING = MISSING
    user_id: int | MISSING = MISSING
    operator_id: int | MISSING = MISSING
    enterprise_proxy_id: int | MISSING = MISSING


class RoleCustomizationResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: str | None | MISSING = MISSING
    level: str | None | MISSING = MISSING
    privileges: list[dict[str, Any]] | None | MISSING = MISSING

    @model_validator(mode="before")
    @classmethod
    def handle_empty_list(cls, data: Any) -> Any:
        if isinstance(data, list) and len(data) == 0:
            return {}
        return data


class GetEligiblePrivilegesForCustomization(VcoRequest):
    role_id: int
    application_id: int | MISSING = MISSING


class EligiblePrivilegeResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: str | None | MISSING = MISSING
    description: str | None | MISSING = MISSING
    granted: bool | None | MISSING = MISSING


class GetRoleCustomizationPrivileges(VcoRequest):
    id_: Annotated[int, Alias("id")]


class RoleCustomizationPrivilegeResult(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: str | None | MISSING = MISSING
    action: str | None | MISSING = MISSING
    granted: bool | None | MISSING = MISSING


class GetSessionPrivileges(VcoRequest):
    pass


class SessionPrivilege(VcoModel):
    """One action on one kind of object that the session is given or denied."""

    object: str
    action: str
    is_deny: bool


class SessionPrivileges(RootModel[dict[str, list[SessionPrivilege]]]):
    """The session's privileges by application, such as SDWAN or ADMIN."""


__all__ = [
    "EligiblePrivilegeResult",
    "GetEligiblePrivilegesForCustomization",
    "GetRoleCustomizationPrivileges",
    "GetRoleCustomizations",
    "GetSessionPrivileges",
    "GetUserTypeRoles",
    "RoleCustomizationPrivilegeResult",
    "RoleCustomizationResult",
    "RoleResult",
    "SessionPrivilege",
    "SessionPrivileges",
]
