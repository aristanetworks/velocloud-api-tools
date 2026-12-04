from typing import assert_type

from pyvelo.client.models.configuration import FirewallData
from pyvelo.core.layers import Edge
from pyvelo.engine.json import Json
from pyvelo.engine.views import segment_entry, view

RAW: Json = {
    "segments": [
        {
            "segment": {"segmentId": 0, "name": "Global Segment"},
            "outbound": [
                {"name": "Web", "match": {}, "action": {"allow_or_deny": "allow"}}
            ],
        }
    ]
}


def test_a_typed_chain_reads_the_rule_name() -> None:
    held = view(FirewallData[Edge], RAW, layer="edge")
    name = segment_entry(held, "Global Segment").outbound[0].name
    _ = assert_type(name, str)
    assert name == "Web"
