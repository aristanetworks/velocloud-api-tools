"""Operations for operator_user."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.operations._tagging import SYSTEM
from pyvelo.client.schemas.operator_user import (
    GetOperatorUser,
    GetOperatorUserApiTokens,
    GetOperatorUsersStatus,
    OperatorUserApiTokenResult,
    OperatorUserResult,
    OperatorUserStatusResult,
)


@final
class OperatorUserGroup(Group):
    """The operator_user operations."""

    get_operator_user = Call(
        method="operatorUser/getOperatorUser",
        request=GetOperatorUser,
        attributes=OperationAttributes(
            entity="user", kind="access", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({SYSTEM}),
        result=OperatorUserResult,
    )
    """Get a specific operator admin user by ID or username.

    Retrieves the specified operator user object. Operator users are the
    highest-privileged administrators on the VCO platform with access to manage
    gateways, partners, enterprises, system properties, and platform-wide settings.
    The user object includes username, email, role, login status, and authentication
    configuration. Useful for inspecting specific operator admin accounts and
    verifying user permissions.

    Returns:
        Operator user object with username, email, role, roleId, isActive,
        lastLogin, and authentication configuration"""

    get_operator_user_api_tokens = ListCall(
        method="operatorUser/getApiTokens",
        request=GetOperatorUserApiTokens,
        attributes=OperationAttributes(
            entity="api_token",
            kind="access",
            effect="read",
            topics=frozenset({"access"}),
        ),
        tags=frozenset({SYSTEM}),
        item=OperatorUserApiTokenResult,
    )
    """Get all API tokens owned by a specific operator user.

    Returns all API tokens allocated to the specified operator user. Operator API
    tokens provide programmatic access to the VCO API with operator-level
    privileges, enabling automation of platform management tasks. Each token record
    includes creation date, expiration, and status. Useful for auditing
    operator-level API access and managing token lifecycle for automation accounts.

    Returns:
        Array of API token objects with name, creation date, expiration, and status"""

    get_operator_users_status = Call(
        method="operatorUser/getOperatorUsersStatus",
        request=GetOperatorUsersStatus,
        attributes=OperationAttributes(
            entity="user", kind="status", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({SYSTEM}),
        result=OperatorUserStatusResult,
    )
    """Get the login and account status for multiple operator users.

    Returns status information for the specified operator users in a single batch
    request. Status includes whether the user account is active, locked, or
    disabled, as well as last login time and session state. Useful for bulk auditing
    of operator admin account status and identifying inactive or locked accounts at
    the platform level.

    Returns:
        Status information for each specified operator user, including active/locked
        state, last login time, and session details"""
