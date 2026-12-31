"""An enterprise network segment's data: its segment ID, delegation and service VLAN."""

from pyvelo.core import VcoModel, VcoRequest


class _NetworkSegmentFields(VcoModel):
    segment_id: int
    delegate_to_enterprise: bool
    delegate_to_enterprise_proxy: bool
    service_vlan: int | None = None


class NetworkSegmentData(_NetworkSegmentFields):
    """The data of a segment as the VCO stores it."""


class NewNetworkSegmentData(_NetworkSegmentFields, VcoRequest):
    """The data of a segment to create."""
