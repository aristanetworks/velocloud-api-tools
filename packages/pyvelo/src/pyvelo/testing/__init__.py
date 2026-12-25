"""Shared testing helpers for pyvelo and downstream packages.

Importable from any test suite that depends on pyvelo. Exposes minimal
fakes (``FakeSegment``, ``FakeEdge``), a JSON-RPC envelope builder,
and ``MockVcoClientFactory``, which builds a client over ``httpx2.MockTransport``.
``network_segment_wire`` builds one item of a ``getEnterpriseNetworkSegments``
answer in wire keys, which a test parses with ``NetworkSegment.model_validate``
so that its fake gives a segment as the VCO's answer does;
``make_segment_resolver`` builds a loaded segment resolver that way.
"""

from pyvelo.testing.fixtures import (
    FakeEdge,
    FakeSegment,
    FakeSegmentData,
    MockVcoClientFactory,
    SegmentSpec,
    make_jsonrpc_response,
    make_module_json,
    make_network_service_resolver,
    make_segment_resolver,
    make_transport,
    network_segment_wire,
)

__all__ = [
    "FakeEdge",
    "FakeSegment",
    "FakeSegmentData",
    "MockVcoClientFactory",
    "SegmentSpec",
    "make_jsonrpc_response",
    "make_module_json",
    "make_network_service_resolver",
    "make_segment_resolver",
    "make_transport",
    "network_segment_wire",
]
