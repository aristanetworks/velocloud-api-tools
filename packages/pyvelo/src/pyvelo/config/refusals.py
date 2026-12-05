"""The resolution errors a row's refusals are reported as."""

from pyvelo.core.identity import (
    HubServiceNotFoundError,
    NetworkServiceIdentity,
    ResolutionError,
    SegmentIdentity,
)
from pyvelo.engine.derive import RowKey
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json, is_dict, is_list


def _unknown_service(key: RowKey) -> ResolutionError:
    return ResolutionError(
        name=key.logical_id,
        identity_type=NetworkServiceIdentity,
        candidates=[],
        message=(
            f"The VCO has no network service with logical ID {key.logical_id}, "
            f"so the {key.ref} row it goes with cannot be added."
        ),
    )


def _unknown_segment(key: RowKey) -> ResolutionError:
    return ResolutionError(
        name=str(key.segment_id),
        identity_type=SegmentIdentity,
        candidates=[],
        message=(
            f"The VCO has no segment with segment ID {key.segment_id}, "
            f"so the {key.ref} row it goes with cannot be added."
        ),
    )


def _wrong_type(found: Finding) -> ResolutionError:
    wanted, held = found.data.get("wanted"), found.data.get("found")
    return ResolutionError(
        name=str(held),
        identity_type=NetworkServiceIdentity,
        candidates=[],
        message=(
            f"The row names a service of type {held!r}, and it wants a service "
            f"of type {wanted!r}."
        ),
        wanted=str(wanted),
    )


def _hub_named(value: Json, logical_id: str) -> str | None:
    if is_dict(value):
        held, name = value.get("logicalId"), value.get("name")
        if isinstance(held, str) and held.lower() == logical_id:
            return name if isinstance(name, str) and name else None
        return next(
            (n for below in value.values() if (n := _hub_named(below, logical_id))),
            None,
        )
    if is_list(value):
        return next(
            (n for below in value if (n := _hub_named(below, logical_id))), None
        )
    return None


def error_of(found: Finding, payload: Json) -> ResolutionError:
    """The resolution error a refusing row finding stands for."""
    data = found.data
    if found.rule == "hub_service_missing":
        hub = str(data.get("hub"))
        return HubServiceNotFoundError(
            hub=_hub_named(payload, hub) or hub,
            segment=str(data.get("segment")),
        )
    if found.rule == "wrong_service_type":
        return _wrong_type(found)
    ref, value = str(data.get("ref")), data.get("value")
    if isinstance(value, int):
        return _unknown_segment(RowKey(ref, "", value))
    return _unknown_service(RowKey(ref, str(value), -1))
