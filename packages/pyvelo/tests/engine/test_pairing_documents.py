from typing import TYPE_CHECKING, cast

from pyvelo.engine.pairing import close_names, pair_document, select, select_all
from pyvelo.engine.places import Place
from pyvelo.engine.schema import List, Whole

from .document_support import PROFILE_QOS, rules_place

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
