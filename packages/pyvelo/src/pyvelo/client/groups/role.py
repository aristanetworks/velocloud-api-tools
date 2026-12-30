"""Operations for role."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.role import (
    EligiblePrivilegeResult,
    GetEligiblePrivilegesForCustomization,
    GetRoleCustomizationPrivileges,
    GetRoleCustomizations,
    GetSessionPrivileges,
    GetUserTypeRoles,
    RoleCustomizationPrivilegeResult,
    RoleCustomizationResult,
    RoleResult,
    SessionPrivileges,
)


@final
class RoleGroup(Group):
    """The role operations."""

    get_user_type_roles = ListCall(
        method="role/getUserTypeRoles",
        request=GetUserTypeRoles,
        attributes=read("access"),
        item=RoleResult,
    )
    """List the roles available for a user type with their IDs, descriptions and
    privileges.
    """

    get_role_customizations = Call(
        method="role/getRoleCustomizations",
        request=GetRoleCustomizations,
        attributes=read("access"),
        result=RoleCustomizationResult,
    )
    """List role customization packages and the changes they make to default
    privileges.
    """

    get_eligible_privileges_for_customization = Call(
        method="role/getEligiblePrivilegesForCustomization",
        request=GetEligiblePrivilegesForCustomization,
        attributes=read("access"),
        result=EligiblePrivilegeResult,
    )
    """List privileges eligible for customization with their names and supported
    actions.
    """

    get_role_customization_privileges = Call(
        method="role/getRoleCustomizationPrivileges",
        request=GetRoleCustomizationPrivileges,
        attributes=read("access"),
        result=RoleCustomizationPrivilegeResult,
    )
    """Inspect the action and grant status of each privilege in a role customization
    package.
    """

    get_session_privileges = Call(
        method="role/getSessionPrivileges",
        request=GetSessionPrivileges,
        attributes=read("access"),
        result=SessionPrivileges,
    )
    """Read what the session's own user or API token may do, by application."""
