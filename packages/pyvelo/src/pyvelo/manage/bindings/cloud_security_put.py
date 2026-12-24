"""Writes of a profile's cloud security service in each segment named."""

from collections.abc import Mapping

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.cloud_security_get import PROVIDER_REF, automated
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.helpers import as_object, module_refs
from pyvelo.manage.bindings.put_helpers import (
    put_refs,
    ref_row,
    required,
    segment_entry,
    segment_row,
    stamped,
    with_module,
)
from pyvelo.manage.model.profile import CloudSecurity
from pyvelo.manage.snapshot import ProfileWire


def _provider_rows(
    module: dict[str, Json], owner: Json, row: dict[str, Json] | None
) -> None:
    rows: list[dict[str, Json]] = []
    for found in module_refs(module, PROVIDER_REF):
        if found.get("segmentLogicalId") != owner:
            rows.append(found)
        elif row is not None and all(r is not row for r in rows):
            rows.append(row)
    if row is not None and all(r is not row for r in rows):
        rows.append(row)
    put_refs(module, PROVIDER_REF, rows)


def automated_service(ctx: Desired, name: str) -> dict[str, Json]:
    """The row of service *name*; PutError if it is not set for automated deployment."""
    service = ctx.cloud_security_service(name)
    if not automated(service):
        raise PutError(f"service {name} is not set for automated deployment")
    return service


def _write(
    module: dict[str, Json], segment: str, value: CloudSecurity, ctx: Desired
) -> None:
    service = automated_service(ctx, value.service)
    entry = segment_entry(as_object(module.get("data")), segment, "deviceSettings")
    found = entry.get("css")
    template = stamped("css_block", sites=[])
    block = found if is_dict(found) else template
    block["enabled"] = True
    logical_id = required(service, "logicalId", f"service {value.service}")
    block["provider"] = {"logicalId": logical_id, "ref": PROVIDER_REF}
    if "config" not in block:
        block["config"] = template["config"]
    entry["css"] = block
    owner = segment_row(module, segment)
    kept = [
        r
        for r in module_refs(module, PROVIDER_REF)
        if r.get("segmentLogicalId") == owner.get("logicalId")
        and r.get("logicalId") == logical_id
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
    _provider_rows(module, segment_row(module, segment).get("logicalId"), None)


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
