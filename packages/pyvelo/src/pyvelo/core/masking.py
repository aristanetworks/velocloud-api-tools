"""Hiding the secrets in the VCO's configuration data."""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json, JsonPath, JsonScalar, map_scalars

_HIDDEN: Final = "***"
_ENCRYPTED: Final = "{ENCRYPTED}"
"""How a secret begins for a user who may not see it, encrypted anew at each read."""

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


def is_secret(field: JsonPath) -> bool:
    """Whether *field* is or lies in a secret; the list positions in it do not count."""
    keys = tuple(step for step in field if isinstance(step, str))
    return any(
        keys[start : start + count] in _SECRETS
        for start in range(len(keys))
        for count in range(1, _MOST_KEYS + 1)
    )


def _is_encrypted(value: JsonScalar) -> bool:
    return isinstance(value, str) and value.startswith(_ENCRYPTED)


def _shown(at: JsonPath, value: JsonScalar) -> Json:
    if value is None or isinstance(value, bool) or value == "":
        return value
    return _HIDDEN if is_secret(at) or _is_encrypted(value) else value


def masked(value: Json, *, at: JsonPath = ()) -> Json:
    """*value*, stored at *at*, with `***` for each secret in it that is set."""
    return map_scalars(value, _shown, at=at)


def masked_object(value: Mapping[str, Json]) -> dict[str, Json]:
    """The object *value* as `masked` returns it."""
    return {key: masked(item, at=(key,)) for key, item in value.items()}


def without_ciphertexts(value: Json) -> Json:
    """A copy of *value* that has only the mark of each encrypted secret."""
    return map_scalars(
        value, lambda _, scalar: _ENCRYPTED if _is_encrypted(scalar) else scalar
    )
