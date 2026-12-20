"""Operations for diagnostic_bundle."""

from __future__ import annotations

# ruff: noqa: TC003  # The catalog resolves helper annotations at runtime.
import datetime as dt
from collections.abc import Sequence
from typing import final

from pydantic import MISSING

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group, ListCall, shaped
from pyvelo.client.schemas.diagnostic_bundles import (
    DeleteDiagnosticBundle,
    DeleteDiagnosticBundleResult,
    DiagnosticBundle,
    GetDiagnosticBundle,
    GetDiagnosticBundles,
    InsertDiagnosticBundle,
    InsertDiagnosticBundleResult,
    UpdateDiagnosticBundle,
    UpdateDiagnosticBundleResult,
)
from pyvelo.client.tags import EDGE

_MIN_TS = dt.datetime.min.replace(tzinfo=dt.UTC)


@final
class DiagnosticBundleGroup(Group):
    """The diagnostic_bundle operations."""

    insert_diagnostic_bundle = Call(
        method="diagnosticBundle/insertDiagnosticBundle",
        request=InsertDiagnosticBundle,
        attributes=OperationAttributes(
            entity="diagnostic_bundle",
            kind="action",
            effect="create",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        result=InsertDiagnosticBundleResult,
    )
    """Request a diagnostic bundle or a packet capture from an Edge.

    ``request.options`` says which: a diagnostic dump, or a capture of the
    packets on one interface. Returns the ID of the new bundle, whose
    status ``get_diagnostic_bundle`` reads."""

    get_diagnostic_bundle = Call(
        method="diagnosticBundle/getDiagnosticBundle",
        request=GetDiagnosticBundle,
        attributes=OperationAttributes(
            entity="diagnostic_bundle",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        result=DiagnosticBundle,
    )
    """Get one diagnostic bundle by its ID.

    The bundle has its status, its Edge and, when it is complete, its upload
    details and download URL."""

    _get_diagnostic_bundles = ListCall(
        method="diagnosticBundle/getDiagnosticBundles",
        request=GetDiagnosticBundles,
        attributes=OperationAttributes(
            entity="diagnostic_bundle",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        item=DiagnosticBundle,
    )

    @shaped(_get_diagnostic_bundles)
    async def get_diagnostic_bundles(
        self, request: GetDiagnosticBundles
    ) -> Sequence[DiagnosticBundle]:
        """List diagnostic bundles for an enterprise, optionally filtered by edge_id.

        VCO always returns the full unsorted list (bundles are stored id-ASC =
        oldest-first). This wrapper applies ``request.sort`` and ``request.count``
        client-side after the response arrives — neither param is sent to VCO,
        since the endpoint does not declare filterSpec support for them and would
        reject them with ``sorting not supported for api``.

        Each returned DiagnosticBundle includes request_id (UUID), status,
        created timestamp, edge identifiers, and (when status is COMPLETE)
        uploadDetails.hash — the SHA shown on the VCO UI. Use this to
        resolve a user-supplied bundle hash to its request_id: list bundles
        for the enterprise, then match uploadDetails.hash to find the
        corresponding bundle entry.
        """
        bundles = await self._get_diagnostic_bundles.send(request)
        ordered = sorted(
            bundles,
            key=lambda b: b.created if b.created is not MISSING else _MIN_TS,
            reverse=request.sort == "desc",
        )
        return ordered[: request.count]

    delete_diagnostic_bundle = Call(
        method="diagnosticBundle/deleteDiagnosticBundle",
        request=DeleteDiagnosticBundle,
        attributes=OperationAttributes(
            entity="diagnostic_bundle",
            kind="action",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
        ),
        tags=frozenset({EDGE}),
        result=DeleteDiagnosticBundleResult,
    )
    """Delete a diagnostic bundle by its ID. Returns the count of rows deleted."""

    update_diagnostic_bundle = Call(
        method="diagnosticBundle/updateDiagnosticBundle",
        request=UpdateDiagnosticBundle,
        attributes=OperationAttributes(
            entity="diagnostic_bundle",
            kind="action",
            effect="update",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        result=UpdateDiagnosticBundleResult,
    )
    """Set when a diagnostic bundle ages out, the one field this updates.

    Returns the count of rows updated."""
