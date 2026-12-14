"""Writes of a profile's cloud security service in each segment named."""

from collections.abc import Mapping
from typing import Final

from pyvelo.config.bindings.cloud_security_get import PROVIDER_REF
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.helpers import as_list, as_object
from pyvelo.config.bindings.put_helpers import (
    put_refs,
    ref_row,
    segment_entry,
    stamped,
    with_module,
)
from pyvelo.config.model.profile import CloudSecurity
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json, is_dict

SEGMENT_REF: Final = "deviceSettings:segment"


def _rows(module: dict[str, Json], ref: str) -> list[dict[str, Json]]:
    found = as_object(module.get("refs")).get(ref)
    return [row for row in (as_list(found) or [found]) if is_dict(row)]


def _segment_row(module: dict[str, Json], segment: str) -> dict[str, Json]:
    for row in _rows(module, SEGMENT_REF):
        if row.get("name") == segment:
            return row
    raise PutError(f"no segment ref row for {segment!r}")


def _provider_rows(
    module: dict[str, Json], owner: Json, row: dict[str, Json] | None
) -> None:
    rows: list[dict[str, Json]] = []
    for found in _rows(module, PROVIDER_REF):
        if found.get("segmentLogicalId") != owner:
            rows.append(found)
        elif row is not None and all(r is not row for r in rows):
            rows.append(row)
    if row is not None and all(r is not row for r in rows):
        rows.append(row)
    put_refs(module, PROVIDER_REF, rows)


def _service(ctx: Desired, name: str) -> dict[str, Json]:
    service = ctx.cloud_security_service(name)
    config = as_object(as_object(service.get("data")).get("config"))
    if config.get("automateDeployment") is not True:
        raise PutError(f"service {name} is not set for automated deployment")
    return service


def _write(
    module: dict[str, Json], segment: str, value: CloudSecurity, ctx: Desired
) -> None:
    service = _service(ctx, value.service)
    entry = segment_entry(as_object(module.get("data")), segment, "deviceSettings")
    found = entry.get("css")
    template = stamped("css_block", sites=[])
    block = found if is_dict(found) else template
    block["enabled"] = True
    block["provider"] = {"logicalId": service["logicalId"], "ref": PROVIDER_REF}
    if "config" not in block:
        block["config"] = template["config"]
    entry["css"] = block
    owner = _segment_row(module, segment)
    kept = [
        r
        for r in _rows(module, PROVIDER_REF)
        if r.get("segmentLogicalId") == owner.get("logicalId")
        and r.get("logicalId") == service["logicalId"]
    ]
    row = kept[0] if kept else ref_row(service, PROVIDER_REF, owner, module)
    _provider_rows(module, owner.get("logicalId"), row)


def _clear(module: dict[str, Json], segment: str) -> None:
    entry = segment_entry(as_object(module.get("data")), segment, "deviceSettings")
    block = entry.get("css")
    if not is_dict(block) or block.get("enabled") is not True:
        return
    block.pop("config", None)
    block["enabled"] = False
    block["provider"] = {"logicalId": "", "ref": PROVIDER_REF}
    _provider_rows(module, _segment_row(module, segment).get("logicalId"), None)


def put_cloud_security(
    wire: ProfileWire, value: Mapping[str, CloudSecurity | None], ctx: Desired
) -> ProfileWire:
    """*wire* with cloud security in each segment named made *value*; None is off."""

    def change(module: dict[str, Json]) -> None:
        for segment, css in value.items():
            if css is None:
                _clear(module, segment)
            else:
                _write(module, segment, css, ctx)

    return with_module(wire, "deviceSettings", change)
