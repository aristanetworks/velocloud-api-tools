"""The errors pyvelo raises survive pickle and copy.

Each keeps its class and attributes.
"""

import copy
import pickle
import uuid
from typing import Any

from pyvelo.client import EventRecoveryError
from pyvelo.client.exceptions import (
    ConfigConflictError,
    LayerUnknownError,
    StreamCursorError,
    VcoApiError,
    VcoClientNotInitializedError,
    VcoCredentialsError,
    VcoEmptyResultError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
    VcoReadOnlyError,
    VcoScanBudgetError,
    VcoTokenOwnerError,
    VcoUserTypeUnknownError,
    VcoWebSocketConnectionError,
    VcoWebSocketDisconnectedError,
    VcoWebSocketError,
    VcoWebSocketTimeoutError,
    VcoWebSocketValidationError,
)
from pyvelo.core.errors import (
    DetachedObjectError,
    GroupOwnershipError,
    UnboundError,
    VcoError,
)
from pyvelo.core.identity import (
    HubService,
    HubServiceNotFoundError,
    NetworkServiceIdentity,
    ResolutionError,
    ResolverNotLoadedError,
    SegmentIdentity,
    resolution_error,
)
from pyvelo.core.patch import PatchError
from pyvelo.core.path import Key, Path
from subclasses import subclasses


def copies(error: Exception) -> list[Any]:
    return [pickle.loads(pickle.dumps(error)), copy.copy(error), copy.deepcopy(error)]


def test_a_conflict_survives_pickling_and_copying() -> None:
    error = ConfigConflictError(1, "v1", "no rows were modified", skipped=True)
    for copied in copies(error):
        assert type(copied) is ConfigConflictError
        assert str(copied) == str(error)
        assert vars(copied) == {
            "module_id": 1,
            "version": "v1",
            "detail": "no rows were modified",
            "skipped": True,
        }


def test_errors_built_from_several_values_survive_pickling() -> None:
    path = Path(("segments", 0, "outbound"))
    operation = VcoOperationError("update", "boom", code=5, data={"x": 1})
    http = VcoHttpError(502, "bad gateway")
    detached = DetachedObjectError("changed", (path,))
    for error in (operation, http, detached):
        for copied in copies(error):
            assert type(copied) is type(error)
            assert str(copied) == str(error)
            assert vars(copied) == vars(error)


def test_notes_and_attributes_set_after_the_error_was_raised_survive() -> None:
    error = ConfigConflictError(1, "v1", "stale")
    error.add_note("saved: QOS")
    error.attached = {"failed": "firewall"}  # pyright: ignore[reportAttributeAccessIssue]
    for copied in copies(error):
        assert copied.__notes__ == ["saved: QOS"]
        assert copied.attached == {"failed": "firewall"}
        assert str(copied) == str(error)


def test_a_copy_does_not_share_the_error_s_notes_or_attributes() -> None:
    error = VcoOperationError("update", "boom", data={"x": [1]})
    error.add_note("one")
    shallow = copy.copy(error)
    shallow.code = 9
    shallow.add_note("two")
    assert error.code is None
    assert error.__notes__ == ["one"]
    deep = copy.deepcopy(error)
    deep.data["x"].append(2)
    assert error.data == {"x": [1]}


def test_every_error_of_the_module_round_trips() -> None:
    path = Path(("segments", 0))
    errors: list[VcoError] = [
        VcoError("plain"),
        VcoClientNotInitializedError(),
        VcoApiError(-32000, "denied", data={"error": [{"code": "X", "path": "a"}]}),
        VcoEmptyResultError("enterprise/get"),
        VcoOperationError("update", "boom", code=5, data={"x": 1}),
        VcoHttpError(502, "bad gateway"),
        VcoRateLimitError(3),
        VcoReadOnlyError("configuration/updateConfigurationModule"),
        StreamCursorError("not a stream cursor"),
        EventRecoveryError("checkpoint", ()),
        VcoScanBudgetError(scanned=20, matched=3, scan_budget=15),
        VcoScanBudgetError(scanned=20, matched=3, scan_budget=15, sorted_read=True),
        VcoWebSocketError("closed"),
        VcoWebSocketConnectionError("no handshake"),
        VcoWebSocketTimeoutError("slow", timeout=2.5),
        VcoWebSocketDisconnectedError("gone"),
        VcoWebSocketValidationError("rejected"),
        VcoUserTypeUnknownError(),
        VcoCredentialsError("VCO_HOST is not set"),
        VcoTokenOwnerError("The API token's row has no network."),
        ConfigConflictError(1, "v1", "stale"),
        UnboundError("not bound"),
        LayerUnknownError(
            "the row has no layer", module_id=1, answer={"id": 1, "data": {}}
        ),
        GroupOwnershipError(
            "one member", group="stateful", field="stateful_firewall_enabled"
        ),
        DetachedObjectError("changed", (path,)),
    ]
    assert {type(error) for error in errors} == {*subclasses(VcoError), VcoError}
    for error in errors:
        for copied in copies(error):
            assert type(copied) is type(error)
            assert copied.args == error.args
            assert str(copied) == str(error)
            assert vars(copied).keys() == vars(error).keys()


def test_an_attribute_that_refers_back_to_the_error_survives() -> None:
    error = VcoOperationError("update", "boom", code=5)
    error.me = error  # pyright: ignore[reportAttributeAccessIssue]
    error.add_note("one")
    loaded, _, deep = copies(error)
    for copied in (loaded, deep):
        assert copied.me is copied
        assert type(copied) is VcoOperationError
        assert copied.__notes__ == ["one"]
    assert deep is not error
    shallow = copy.copy(error)
    assert shallow.me is error  # pyright: ignore[reportAttributeAccessIssue]
    shallow.add_note("two")
    assert error.__notes__ == ["one"]


def test_a_resolution_error_keeps_its_message_and_attributes_through_copies() -> None:
    error = ResolutionError(
        name="Corp", identity_type=SegmentIdentity, candidates=["Corporate", "Core"]
    )
    error.add_note("looked in the cache")
    for copied in copies(error):
        assert type(copied) is ResolutionError
        assert copied.args == error.args
        assert str(copied) == str(error) == error.args[0]
        assert (copied.name, copied.identity_type, copied.candidates) == (
            "Corp",
            SegmentIdentity,
            ["Corporate", "Core"],
        )
        assert copied.__notes__ == ["looked in the cache"]
    assert copy.copy(error).candidates is error.candidates
    assert copy.deepcopy(error).candidates is not error.candidates
    shallow = copy.copy(error)
    shallow.add_note("two")
    assert error.__notes__ == ["looked in the cache"]


def test_a_resolver_not_loaded_error_keeps_its_class_message_and_identity_type_through_copies() -> (  # noqa: E501 (a test's name)
    None
):
    error = ResolverNotLoadedError(NetworkServiceIdentity)
    error.add_note("while resolving a ref")
    for copied in copies(error):
        assert type(copied) is ResolverNotLoadedError
        assert copied.args == error.args
        assert str(copied) == str(error)
        assert "resolver for NetworkServiceIdentity" in str(copied)
        assert copied.identity_type is NetworkServiceIdentity
        assert (copied.name, copied.candidates) == ("", [])
        assert copied.__notes__ == ["while resolving a ref"]


def test_a_hub_service_not_found_error_keeps_its_class_message_and_attributes_through_copies() -> (  # noqa: E501 (a test's name)
    None
):
    path = Path.parse('segments["Global Segment"].rules["r1"].action.route_cfg')
    error = HubServiceNotFoundError(hub="Hub-A", segment="Global Segment", path=path)
    error.add_note("while planning QOS")
    for copied in copies(error):
        assert type(copied) is HubServiceNotFoundError
        assert copied.args == error.args
        assert str(copied) == str(error)
        assert (copied.hub, copied.segment, copied.path) == (
            "Hub-A",
            "Global Segment",
            path,
        )
        assert (copied.name, copied.identity_type, copied.candidates) == (
            "Hub-A",
            HubService,
            [],
        )
        assert copied.__notes__ == ["while planning QOS"]
    assert isinstance(error, ResolutionError)


def test_a_resolution_error_given_its_own_message_keeps_it() -> None:
    error = ResolutionError(
        name="x", identity_type=SegmentIdentity, candidates=[], message="no such thing"
    )
    for copied in copies(error):
        assert str(copied) == "no such thing"
        assert copied.identity_type is SegmentIdentity


def test_a_located_resolution_error_keeps_its_path_through_copies() -> None:
    error = ResolutionError(name="Gest", identity_type=SegmentIdentity, candidates=[])
    error.locate(Path(("lan", "segment_id")))
    _ = error.under(Path(("segments", Key("Guest"))))
    full = Path(("segments", Key("Guest"), "lan", "segment_id"))
    for copied in copies(error):
        assert type(copied) is ResolutionError
        assert (copied.path, copied.wanted) == (full, None)
        assert str(copied) == str(error) == f"{full}: Unknown segment: 'Gest'."


def test_a_resolution_error_of_a_service_type_keeps_it_and_its_candidates() -> None:
    error = resolution_error(
        NetworkServiceIdentity, "dns-x", ["dns-a", "dns-b"], wanted="dns"
    )
    error.locate(Path(("dns", "primary_provider", "service")))
    assert sorted(error.candidates) == ["dns-a", "dns-b"]
    for copied in copies(error):
        assert type(copied) is ResolutionError
        assert (copied.wanted, copied.candidates, copied.path) == (
            "dns",
            error.candidates,
            error.path,
        )
        assert str(copied) == str(error)
        assert copied.identity_type is NetworkServiceIdentity
    assert copy.deepcopy(error).candidates is not error.candidates


def test_a_patch_error_keeps_its_path_kind_and_notes_through_copies() -> None:
    error = PatchError("no such field", Path(("segments", 0, "name")), "unknown_field")
    error.add_note("in the second patch")
    for copied in copies(error):
        assert type(copied) is PatchError
        assert copied.args == error.args
        assert str(copied) == str(error)
        assert (copied.message, copied.path, copied.kind) == (
            "no such field",
            Path(("segments", 0, "name")),
            "unknown_field",
        )
        assert copied.__notes__ == ["in the second patch"]


def test_a_hub_service_message_names_the_hub_by_logical_id_when_it_has_no_name() -> (
    None
):
    logical_id = str(uuid.UUID(int=7))
    named = HubServiceNotFoundError(
        hub="Hub-A", segment="Global Segment", path=Path(("p",))
    )
    unnamed = HubServiceNotFoundError(
        hub=logical_id, segment="Global Segment", path=Path(("p",))
    )

    assert '"name": "Hub-A"' in str(named)
    assert '"logical_id"' not in str(named)
    assert f'"logical_id": "{logical_id}"' in str(unnamed)
    assert '"name"' not in str(unnamed)


# --- an error names its module by its python name -----------------------------------
