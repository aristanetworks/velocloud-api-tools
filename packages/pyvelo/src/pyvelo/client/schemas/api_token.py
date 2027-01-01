"""The API token calls every scope shares, and the token owner read."""

import uuid
from dataclasses import dataclass
from typing import Annotated, Literal

from pydantic import MISSING, PlainSerializer, SecretStr

from pyvelo.client.enums import UserType
from pyvelo.core import Alias, VcoModel, VcoRequest, VcoTimestamp


class ApiTokenRow(VcoModel):
    id_: Annotated[int | None | MISSING, Alias("id")] = MISSING
    name: str | None | MISSING = MISSING
    created: VcoTimestamp | None | MISSING = MISSING
    expiration: VcoTimestamp | None | MISSING = MISSING
    token_uuid: uuid.UUID | None = None
    created_for_operator_user_id: int | None = None
    created_for_enterprise_user_id: int | None = None
    enterprise_proxy_id: int | None = None
    enterprise_id: int | None = None
    network_id: int | None = None


class CreateApiToken(VcoRequest):
    name: str
    lifetime_ms: int


class CreateUserApiToken(CreateApiToken):
    enterprise_user_id: int


class CreatedApiToken(VcoModel):
    id_: Annotated[int, Alias("id")]


class ApiTokenId(VcoRequest):
    id_: Annotated[int, Alias("id")]


class ApiTokenValue(VcoModel):
    token: SecretStr


class RefreshApiToken(VcoRequest):
    api_token: Annotated[
        SecretStr, PlainSerializer(SecretStr.get_secret_value, when_used="json")
    ]


class GetUserById(VcoRequest):
    id_: Annotated[int, Alias("id")]


class GetUserByName(VcoRequest):
    username: str


class TokenOwnerRecord(VcoModel):
    """The fields of an operator, MSP or enterprise user that the token owner keeps."""

    id_: Annotated[int, Alias("id")]
    username: str
    email: str | None = None
    first_name: str | None = None
    last_name: str | None = None
    role_id: int | None = None
    role_name: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class _OwnerBase:
    user_id: int
    username: str
    email: str | None
    first_name: str | None
    last_name: str | None
    role_id: int | None
    role_name: str | None
    network_id: int


@dataclass(frozen=True, slots=True, kw_only=True)
class OperatorOwner(_OwnerBase):
    """An API token owner who is an operator user."""

    user_type: Literal[UserType.OPERATOR] = UserType.OPERATOR


@dataclass(frozen=True, slots=True, kw_only=True)
class MspOwner(_OwnerBase):
    """An API token owner who is a partner (MSP) user."""

    user_type: Literal[UserType.MSP] = UserType.MSP
    enterprise_proxy_id: int


@dataclass(frozen=True, slots=True, kw_only=True)
class EnterpriseOwner(_OwnerBase):
    """An API token owner who is an enterprise user."""

    user_type: Literal[UserType.ENTERPRISE] = UserType.ENTERPRISE
    enterprise_id: int


type TokenOwner = OperatorOwner | MspOwner | EnterpriseOwner
