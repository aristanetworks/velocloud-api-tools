"""Hiding the secrets in the VCO's configuration data."""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json, is_dict, is_list

_HIDDEN: Final = "***"
_ENCRYPTED: Final = "{ENCRYPTED}"
"""How a secret begins that the VCO gives only in encrypted form."""

_SECRETS: Final[frozenset[tuple[str, ...]]] = frozenset(
    {
        ("activationKey",),
        ("adminPassword",),
        ("apiKey",),
        ("apiToken",),
        ("authKey",),
        ("authPassphrase",),
        ("clientSecret",),
        ("companySecret",),
        ("endpointProperties", "key"),
        ("ispKey",),
        ("loginToken",),
        ("md5Password",),
        ("ntpServer", "keys", "key"),
        ("passphrase",),
        ("password",),
        ("privateKey",),
        ("privateKeyPassword",),
        ("psk",),
        ("registrationPassword",),
        ("secret",),
        ("secretAccessKey",),
        ("secretKey",),
        ("sessionToken",),
        ("sharedKey",),
        ("sharedSecret",),
        ("sicKey",),
        ("simPin",),
        ("snmpv2c", "community"),
        ("snmpv2c", "communityList"),
        ("userPsk",),
    }
)
"""The fields that hold a secret, each by its last keys: as few as tell it apart."""
_MOST_KEYS: Final = max(map(len, _SECRETS))


def is_secret(field: tuple[str, ...]) -> bool:
    """Whether *field*, its keys without list positions, is or lies in a secret."""
    return any(
        field[start : start + count] in _SECRETS
        for start in range(len(field))
        for count in range(1, _MOST_KEYS + 1)
    )


def _hidden(value: Json) -> Json:
    """*value* with every scalar in it hidden, but not switches, nulls and blanks."""
    if is_dict(value):
        return {key: _hidden(item) for key, item in value.items()}
    if is_list(value):
        return [_hidden(item) for item in value]
    return value if value is None or isinstance(value, bool) or value == "" else _HIDDEN


def masked(value: Json, *, at: tuple[str, ...] = ()) -> Json:
    """*value*, stored in field *at*, with `***` for each secret at any depth."""
    if is_secret(at):
        return _hidden(value)
    if is_dict(value):
        return masked_object(value, at=at)
    if is_list(value):
        return [masked(item, at=at) for item in value]
    if isinstance(value, str) and value.startswith(_ENCRYPTED):
        return _HIDDEN
    return value


def masked_object(
    value: Mapping[str, Json], *, at: tuple[str, ...] = ()
) -> dict[str, Json]:
    """The object *value* as `masked` returns it."""
    return {key: masked(item, at=(*at, key)) for key, item in value.items()}
