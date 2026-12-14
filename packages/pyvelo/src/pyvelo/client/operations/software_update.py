"""The client's ``softwareUpdate/`` methods: the software and firmware updates."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.client.filters.translate import split
from pyvelo.client.operations._tagging import SYSTEM, domain_tag
from pyvelo.client.schemas.software_update import (
    GenericSoftwareUpdateResult,
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)

if TYPE_CHECKING:
    from pyvelo.client._client_protocol import VcoClientBaseProtocol
    from pyvelo.client.paged import Paged
    from pyvelo.core.filters import Filter, Sort


class SoftwareUpdateMixin(Protocol):
    """Operations for softwareUpdate/ API endpoints."""

    @domain_tag(SYSTEM)
    def get_software_updates_list(
        self: VcoClientBaseProtocol,
        request: GetSoftwareUpdatesList,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[GenericSoftwareUpdateResult]:
        """Read the software images available to edges.

        The VCO applies what it can of *filters* and *sort*; pyvelo applies the rest
        and records the split as the read's ``filter_report``, with *quick_search*,
        which is matched literally.
        """
        plan = split(
            filters,
            GetSoftwareUpdatesList.filterable,
            None,
            sort=sort,
            quick_search=quick_search,
        )
        return plan.apply(
            self.paged(
                "softwareUpdate/getSoftwareUpdatesList",
                plan.request(request),
                GenericSoftwareUpdateResult,
            )
        )

    @domain_tag(SYSTEM)
    def get_firmware_updates_list(
        self: VcoClientBaseProtocol,
        request: GetFirmwareUpdatesList,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[GenericSoftwareUpdateResult]:
        """Read the firmware images available to edges.

        The VCO applies what it can of *filters* and *sort*; pyvelo applies the rest
        and records the split as the read's ``filter_report``, with *quick_search*,
        which is matched literally.
        """
        plan = split(
            filters,
            GetFirmwareUpdatesList.filterable,
            None,
            sort=sort,
            quick_search=quick_search,
        )
        return plan.apply(
            self.paged(
                "softwareUpdate/getFirmwareUpdatesList",
                plan.request(request),
                GenericSoftwareUpdateResult,
            )
        )
