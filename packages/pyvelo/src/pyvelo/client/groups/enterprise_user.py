"""Operations for enterprise_user."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.operations._tagging import (
    ADMIN,
)
from pyvelo.client.schemas.enterprise_user import (
    EnterpriseUserApiTokenItem,
    EnterpriseUserResult,
    EnterpriseUsersStatusResult,
    GetEnterpriseUser,
    GetEnterpriseUserApiTokens,
    GetEnterpriseUsersStatus,
)


@final
class EnterpriseUserGroup(Group):
    """The enterprise_user operations."""

    get_enterprise_user = Call(
        method="enterpriseUser/getEnterpriseUser",
        request=GetEnterpriseUser,
        attributes=OperationAttributes(
            entity="user", kind="access", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseUserResult,
    )
    """Get a specific enterprise admin user by ID or username.

    Retrieves the specified enterprise user object including username, email, role,
    login status, last login time, two-factor authentication settings, and other
    account attributes. Enterprise users are administrator accounts that can manage
    the enterprise's SD-WAN configuration, monitor edges, and access reports. Useful
    for retrieving specific user account details and verifying user permissions.

    Returns:
        Enterprise user object with username, email, role, roleId, isActive,
        lastLogin, and authentication configuration"""

    get_enterprise_user_api_tokens = ListCall(
        method="enterpriseUser/getApiTokens",
        request=GetEnterpriseUserApiTokens,
        attributes=OperationAttributes(
            entity="api_token",
            kind="access",
            effect="read",
            topics=frozenset({"access"}),
        ),
        tags=frozenset({ADMIN}),
        item=EnterpriseUserApiTokenItem,
    )
    """Get all API tokens owned by a specific enterprise user.

    Returns all API tokens allocated to the specified enterprise user. API tokens
    provide programmatic access to the VCO API with the same permissions as the
    owning user. Each token record includes creation date, expiration, and status.
    Useful for auditing which API tokens a user has created and managing token
    lifecycle for automation accounts.

    Returns:
        Array of API token objects with name, creation date, expiration, and status"""

    get_enterprise_users_status = Call(
        method="enterpriseUser/getEnterpriseUsersStatus",
        request=GetEnterpriseUsersStatus,
        attributes=OperationAttributes(
            entity="user", kind="status", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseUsersStatusResult,
    )
    """Get the login and account status for multiple enterprise users.

    Returns status information for the specified enterprise users in a single batch
    request. Status includes whether the user account is active, locked, or
    disabled, as well as last login time and session state. Useful for bulk auditing
    of user account status across an enterprise and identifying inactive or locked
    accounts.

    Returns:
        Status information for each specified user, including active/locked state,
        last login time, and session details"""
