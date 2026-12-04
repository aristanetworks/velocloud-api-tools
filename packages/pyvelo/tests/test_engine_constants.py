from typing import TYPE_CHECKING, cast

from pyvelo.client.models.configuration.common import SEGMENT_LISTS
from pyvelo.client.models.configuration.profile_segments import (
    descriptor_of,
    new_segment_entry,
)
from pyvelo.core.identity import SERVICE_TYPES
from pyvelo.engine import derive, segments
from pyvelo.engine.schema import ENGINE_REF_ROWS, MODULE_ROOTS, schema_of
from segment_helpers import GUEST, identity

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

ENGINE_ONLY = frozenset(row.name for row in ENGINE_REF_ROWS.values())


def test_the_service_types_are_todays() -> None:
    assert dict(derive.SERVICE_TYPES) == dict(SERVICE_TYPES)


def test_the_names_only_the_engine_derives_are_the_qos_route_rows() -> None:
    assert {"deviceSettings:dataCenter", "deviceSettings:vpn:dataCenter"} == ENGINE_ONLY
    assert derive.client_refs(schema_of(MODULE_ROOTS["QOS"])) >= ENGINE_ONLY


def test_the_segment_templates_are_todays() -> None:
    entry = identity(GUEST)
    for name in segments.shared_modules():
        descriptor = cast("Json", descriptor_of(entry))
        assert segments.template_entry(name, descriptor) == (
            new_segment_entry(name, entry)
        )
    assert dict(segments.EMPTY_LISTS) == SEGMENT_LISTS
