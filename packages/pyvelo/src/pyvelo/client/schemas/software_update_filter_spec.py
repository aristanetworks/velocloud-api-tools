"""What the ``softwareUpdate/`` software and firmware lists filter and sort on.

| rule | meaning |
| --- | --- |
| root | the VCO reads only an ``and`` root; a tree is always sent under one |
| values | text only, no empty ``in``, no range tests |
| text tests | the VCO ignores case, equality included; pyvelo does too |
| LIKE wildcards (``%``, ``_``, backslash) | tested by pyvelo; refused on ``name`` |
| ``name`` | VCO only: matches the name or the file name; its sort ties by file name |
| ``device_family`` | ``devicefamily`` in a filter, ``deviceFamily`` in a sort |
| ``update_type`` | the VCO's on the firmware list, pyvelo's on the software list |
| sorts | the VCO's on the fields it filters and ``deprecated``; the rest pyvelo's |
| ``version``, ``build_number`` sorts | as text, so ``4.10`` before ``4.3`` |
| no sort | the VCO's ``id`` order |
"""

from typing import Final

from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.filters.spec import (
    Bool,
    Date,
    EnumOf,
    Field,
    Integer,
    Text,
    client,
    server,
)
from pyvelo.client.filters.wire import TreeWire

SOFTWARE_UPDATES_WIRE: Final = TreeWire(
    {
        "==": "is",
        "!=": "isNot",
        "in": "in",
        "not_in": "notIn",
        "contains": "contains",
        "not_contains": "notContains",
        "starts_with": "startsWith",
        "not_starts_with": "notStartsWith",
        "ends_with": "endsWith",
        "not_ends_with": "notEndsWith",
        "is_null": "isNull",
        "is_not_null": "isNotNull",
    },
    like_wildcards=True,
    and_root=True,
)

_UPDATE_TYPE: Final = EnumOf(SoftwareUpdateType)

_SHARED_FIELDS: Final[tuple[Field, ...]] = (
    Field("name", Text, server("name"), sort="server", vco_only=True),
    Field("file_name", Text, client("file_name"), sort="client"),
    Field("version", Text, server("version"), sort="server"),
    Field("build_number", Text, server("buildNumber"), sort="server"),
    Field(
        "device_family",
        Text,
        server("devicefamily"),
        sort="server",
        sort_name="deviceFamily",
    ),
    Field(
        "deprecated",
        Bool,
        client("deprecated"),
        sort="server",
        sort_name="deprecated",
    ),
    Field("id", Integer, client("id_"), sort="client"),
    Field("modified", Date, client("modified"), sort="client"),
)

SOFTWARE_UPDATE_FIELDS: Final[tuple[Field, ...]] = (
    *_SHARED_FIELDS,
    Field("update_type", _UPDATE_TYPE, client("update_type"), sort="client"),
)

FIRMWARE_UPDATE_FIELDS: Final[tuple[Field, ...]] = (
    *_SHARED_FIELDS,
    Field("update_type", _UPDATE_TYPE, server("updateType"), sort="server"),
)
