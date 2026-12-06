import uuid
from typing import Any, Final

from pyvelo.engine.json import Json
from pyvelo.engine.new_ids import new_id_tokens, tokened
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from segment_helpers import GLOBAL, descriptor

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
SCOPE: Final = Scope("profile", "deviceSettings")
STORED: Final = "0bad0bad-0000-4000-8000-000000000001"
FILTER_TOKEN: Final = '<new: deviceSettings.segments["Global Segment"].bgp.filters[a]>'


def made() -> str:
    return str(uuid.uuid4())


def payload(a: str, b: str, neighbor: str, points_at: str) -> Json:
    bgp: dict[str, Any] = {
        "filters": [
            {"id": STORED, "name": "kept", "rules": []},
            {"id": a, "name": "a", "rules": []},
            {"id": b, "name": "b", "rules": []},
        ],
        "neighbors": [
            {
                "id": neighbor,
                "neighborIp": "192.0.2.1",
                "inboundFilter": {"ids": [points_at, STORED]},
                "defaultRouteFilterIds": [points_at],
            }
        ],
    }
    return {"segments": [{"segment": descriptor(GLOBAL), "bgp": bgp}]}


STORED_DATA: Final[Json] = {
    "segments": [
        {
            "segment": descriptor(GLOBAL),
            "bgp": {"filters": [{"id": STORED, "name": "kept", "rules": []}]},
        }
    ]
}


def canonical(data: Json) -> Json:
    return tokened(data, new_id_tokens(DS, "deviceSettings", STORED_DATA, data, SCOPE))


def test_payloads_differing_only_in_made_ids_have_one_canonical_form() -> None:
    a, b, n = made(), made(), made()
    one = payload(a, b, n, a)
    two = payload(made(), made(), made(), "")
    two_bgp: Any = two
    two_bgp["segments"][0]["bgp"]["neighbors"][0]["inboundFilter"]["ids"][0] = two_bgp[
        "segments"
    ][0]["bgp"]["filters"][1]["id"]
    two_bgp["segments"][0]["bgp"]["neighbors"][0]["defaultRouteFilterIds"] = [
        two_bgp["segments"][0]["bgp"]["filters"][1]["id"]
    ]

    assert canonical(one) == canonical(two)


def test_each_made_id_and_its_references_become_the_items_token() -> None:
    a, b, n = made(), made(), made()
    found: Any = canonical(payload(a, b, n, a))
    bgp = found["segments"][0]["bgp"]

    assert [f["id"] for f in bgp["filters"]] == [
        STORED,
        FILTER_TOKEN,
        '<new: deviceSettings.segments["Global Segment"].bgp.filters[b]>',
    ]
    (item,) = bgp["neighbors"]
    assert item["id"] == (
        '<new: deviceSettings.segments["Global Segment"].bgp.neighbors["192.0.2.1"]>'
    )
    assert item["inboundFilter"]["ids"] == [FILTER_TOKEN, STORED]
    assert item["defaultRouteFilterIds"] == [FILTER_TOKEN]


def test_a_reference_to_another_new_item_has_another_canonical_form() -> None:
    a, b, n = made(), made(), made()

    assert canonical(payload(a, b, n, a)) != canonical(payload(a, b, n, b))


def test_a_stored_id_is_kept_as_itself() -> None:
    assert new_id_tokens(DS, "deviceSettings", STORED_DATA, STORED_DATA, SCOPE) == {}
