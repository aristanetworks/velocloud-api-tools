from typing import TYPE_CHECKING, cast

from pairing_oracles import close_names
from pyvelo.client.models.configuration.device_settings.segment import SegmentBgp
from pyvelo.engine.pairing import pair_document, select, select_all
from pyvelo.engine.places import Place, field_place, root_place
from pyvelo.engine.schema import List, Object, Whole, schema_of

from .document_support import PROFILE_QOS, QOS, rules_place

if TYPE_CHECKING:
    from pyvelo.engine.json import Json


def test_select_all_returns_every_match() -> None:
    items: list[Json] = [{"name": "Web"}, {"name": "Web"}, {"name": "Mail"}]
    assert select_all(rules_place(), items, "Web", PROFILE_QOS) == (0, 1)
    assert select_all(rules_place(), items, "#2", PROFILE_QOS) == (2,)
    assert select_all(rules_place(), items, "Nope", PROFILE_QOS) == ()
    assert select(rules_place(), items, "Web", PROFILE_QOS) is None


def test_a_key_wins_over_a_position() -> None:
    items: list[Json] = [{"name": "#1"}, {"name": "Web"}]
    assert select_all(rules_place(), items, '"#1"', PROFILE_QOS) == (0,)
    assert select_all(rules_place(), items, "#1", PROFILE_QOS) == (1,)


def test_repeated_keys_pair_in_order() -> None:
    stored: list[Json] = [
        {"name": "Web", "ruleLogicalId": "a"},
        {"name": "Web", "ruleLogicalId": "b"},
    ]
    given: list[Json] = [{"name": "Web"}, {"name": "Web"}]
    assert pair_document(rules_place(), stored, given, PROFILE_QOS).pairs == (
        (0, 0),
        (1, 1),
    )


def test_an_alt_key_pairs_first() -> None:
    stored: list[Json] = [
        {"name": "Web", "ruleLogicalId": "a"},
        {"name": "Mail", "ruleLogicalId": "b"},
    ]
    given: list[Json] = [{"name": "Renamed", "ruleLogicalId": "b"}]
    matching = pair_document(rules_place(), stored, given, PROFILE_QOS)
    assert matching.pairs == ((1, 0),)
    assert matching.only_a == (0,)
    assert not matching.whole


def test_an_unknown_alt_key_pairs_nothing() -> None:
    stored: list[Json] = [{"name": "Web", "ruleLogicalId": "a"}]
    given: list[Json] = [{"name": "Web", "ruleLogicalId": "zzz"}]
    matching = pair_document(rules_place(), stored, given, PROFILE_QOS)
    assert (matching.pairs, matching.only_a, matching.only_b) == ((), (0,), (0,))


def test_close_names() -> None:
    assert close_names("Web-alow", ["Web-allow", "Mail", "web alow"]) == (
        "Web-allow",
        "web alow",
    )
    assert close_names("ab", ["ac"]) == ()
    assert close_names("Web", ["Web"]) == ()


def test_a_whole_list_pairs_nothing() -> None:
    place = Place(
        rules_place().path, List(cast("List", rules_place().node).item, Whole()), None
    )
    matching = pair_document(place, [{"a": 1}], [{"a": 1}, {"a": 2}], PROFILE_QOS)
    assert (matching.pairs, matching.only_a, matching.only_b, matching.whole) == (
        (),
        (0,),
        (0, 1),
        True,
    )


def test_a_selector_reads_a_spaced_key_and_the_parts_split_at_commas() -> None:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    named: list[Json] = [{"segment": {"name": "Global Segment"}}]
    assert select(segments, named, "Global Segment", PROFILE_QOS) == 0
    bgp = schema_of(SegmentBgp)
    aggregation = field_place(root_place(bgp), bgp.field("aggregation"))
    assert isinstance(aggregation.node, List)
    item = aggregation.node.item
    assert isinstance(item, Object)
    prefix, length = item.field("prefix").wire, item.field("prefix_length").wire
    routes: list[Json] = [{prefix: "10.0.0.0", length: 24}]
    assert select(aggregation, routes, "10.0.0.0,24", PROFILE_QOS) == 0
    assert select(aggregation, routes, '"10.0.0.0",24', PROFILE_QOS) == 0
