"""Operations for operator_user."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    API_TOKEN_ACCESS_READ,
    USER_ACCESS_READ,
    USER_STATUS_READ,
)
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.operator_user import (
    GetOperatorUser,
    GetOperatorUserApiTokens,
    GetOperatorUsersStatus,
    OperatorUserApiTokenResult,
    OperatorUserResult,
    OperatorUserStatusResult,
)
from pyvelo.client.tags import SYSTEM


@final
class OperatorUserGroup(Group):
    """The operator_user operations."""

    get_operator_user = Call(
        method="operatorUser/getOperatorUser",
        request=GetOperatorUser,
        attributes=USER_ACCESS_READ,
        tags=frozenset({SYSTEM}),
        result=OperatorUserResult,
    )
    """Read an operator's username, email, role and role ID."""

    get_operator_user_api_tokens = ListCall(
        method="operatorUser/getApiTokens",
        request=GetOperatorUserApiTokens,
        attributes=API_TOKEN_ACCESS_READ,
        tags=frozenset({SYSTEM}),
        item=OperatorUserApiTokenResult,
    )
    """List the operator's API token names and lifetimes."""

    get_operator_users_status = Call(
        method="operatorUser/getOperatorUsersStatus",
        request=GetOperatorUsersStatus,
        attributes=USER_STATUS_READ,
        tags=frozenset({SYSTEM}),
        result=OperatorUserStatusResult,
    )
    """Check account status for each selected operator."""
