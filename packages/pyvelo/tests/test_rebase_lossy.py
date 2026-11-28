import uuid
from typing import Annotated

from pydantic import MISSING, Field
from pyvelo.core import ConfigContext, EdgeOnly, VcoModel
from pyvelo.core.fields import KeyField, OverrideFlag
from pyvelo.core.rebase import (
    Path,
    carry_unset_defaults,
    find_lossy_assignments,
    is_override_flag,
)

from .test_rebase import Root, Rs


class Opt(VcoModel):
    label: str | None = None
    extra: int | MISSING = MISSING


def dump(m: VcoModel) -> dict[str, object]:
    return m.model_dump(mode="json", by_alias=True)


def lossy(base: VcoModel, cur: VcoModel) -> list[Path]:
    return find_lossy_assignments(base, cur, dump(base), dump(cur))


RAW = {
    "segments": [{"segment": {"segmentId": 0, "name": "A"}, "rules": [{"name": "r1"}]}]
}


def test_assigning_the_default_on_an_absent_key_is_lossy() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.logging_enabled = False
    assert lossy(base, cur) == ["logging_enabled"]


def test_assigning_a_different_value_is_not_lossy() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.logging_enabled = True
    assert lossy(base, cur) == []


def test_key_present_in_raw_is_not_lossy() -> None:
    raw = {**RAW, "loggingEnabled": False}
    base, cur = Root.model_validate(raw), Root.model_validate(raw)
    cur.logging_enabled = False
    assert lossy(base, cur) == []


def test_nested_through_keyed_lists() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.segments[0].rules[0].port = 0
    assert lossy(base, cur) == ["segments[A].rules[r1].port"]


def test_missing_and_none_are_not_lossy() -> None:
    base, cur = Opt.model_validate({}), Opt.model_validate({})
    cur.label = None
    cur.extra = MISSING
    assert lossy(base, cur) == []


def test_items_only_in_current_are_ignored() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.segments.append(
        type(cur.segments[0]).model_validate({"segment": {"segmentId": 1, "name": "B"}})
    )
    assert lossy(base, cur) == []


# --- behaviour the cases above do not pin ----------------------------------


class Inner(VcoModel):
    x: int = 0
    y: int = 0


class Outer(VcoModel):
    inner: Inner = Field(default_factory=Inner)
    items: list[Inner] = Field(default_factory=list)


def test_nested_model_absent_from_raw_is_walked() -> None:
    base, cur = Outer.model_validate({}), Outer.model_validate({})
    cur.inner.x = 0
    assert lossy(base, cur) == ["inner.x"]


def test_assigned_model_equal_to_its_default_is_one_path() -> None:
    base, cur = Outer.model_validate({}), Outer.model_validate({})
    cur.inner = Inner(x=0)
    assert lossy(base, cur) == ["inner"]


def test_field_absent_from_raw_and_changed_is_written_whole() -> None:
    base, cur = Outer.model_validate({}), Outer.model_validate({})
    cur.inner = Inner(x=0, y=5)  # x is the default, but the whole value is written
    assert lossy(base, cur) == []


def test_unkeyed_list_pairs_by_position_when_lengths_match() -> None:
    raw = {"items": [{"y": 1}, {"x": 1}]}
    base, cur = Outer.model_validate(raw), Outer.model_validate(raw)
    cur.items[0].x = 0
    cur.items[1].y = 0
    assert lossy(base, cur) == ["items[#0].x", "items[#1].y"]


def test_unkeyed_list_of_other_length_is_not_walked() -> None:
    raw = {"items": [{"y": 1}]}
    base, cur = Outer.model_validate(raw), Outer.model_validate(raw)
    cur.items[0].x = 0
    cur.items.append(Inner(y=2))
    assert lossy(base, cur) == []


def test_keyed_items_are_paired_by_key_not_position() -> None:
    raw = {
        "segments": [
            {"segment": {"segmentId": 0, "name": "A"}, "rules": [{"name": "r1"}]},
            {"segment": {"segmentId": 1, "name": "B"}, "rules": [{"name": "r1"}]},
        ]
    }
    base, cur = Root.model_validate(raw), Root.model_validate(raw)
    cur.segments.reverse()
    cur.segments[0].rules[0].port = 0  # segment B
    assert lossy(base, cur) == ["segments[B].rules[r1].port"]


def test_keyed_list_with_repeated_keys_is_walked_by_position_when_unchanged() -> None:
    # rebase keeps raw whole when the list is unchanged, so the assignment is dropped
    raw = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "A"},
                "rules": [{"name": "r"}, {"name": "r"}],
            }
        ]
    }
    base, cur = Root.model_validate(raw), Root.model_validate(raw)
    cur.segments[0].rules[0].port = 0
    assert lossy(base, cur) == ["segments[A].rules[#0].port"]


def test_keyed_list_with_repeated_keys_changed_elsewhere_is_not_walked() -> None:
    # a changed list is written whole from the dump, so the assignment is kept
    raw = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "A"},
                "rules": [{"name": "r"}, {"name": "r"}],
            }
        ]
    }
    base, cur = Root.model_validate(raw), Root.model_validate(raw)
    cur.segments[0].rules[0].port = 0
    cur.segments[0].rules[1].port = 9
    assert lossy(base, cur) == []


class Opt2(VcoModel):
    name: str | None = None
    port: int = 0


class Opt2s(VcoModel):
    rules: Annotated[list[Opt2], KeyField("name")] = Field(default_factory=list)


def test_keyed_list_with_a_missing_key_is_walked_by_key_when_unchanged() -> None:
    raw = {"rules": [{"name": "r1"}, {"port": 1}]}
    base, cur = Opt2s.model_validate(raw), Opt2s.model_validate(raw)
    cur.rules[0].port = 0
    assert lossy(base, cur) == ["rules[r1].port"]


def test_keyed_list_with_a_missing_key_changed_elsewhere_is_not_walked() -> None:
    raw = {"rules": [{"name": "r1"}, {"port": 1}]}
    base, cur = Opt2s.model_validate(raw), Opt2s.model_validate(raw)
    cur.rules[0].port = 0
    cur.rules[1].port = 9
    assert lossy(base, cur) == []


def test_unkeyed_list_changed_elsewhere_is_not_walked() -> None:
    # the list is written whole from the dump, which includes the assigned default
    raw = {"items": [{"y": 1}]}
    base, cur = Outer.model_validate(raw), Outer.model_validate(raw)
    cur.items[0].x = 0
    cur.items[0].y = 7
    assert lossy(base, cur) == []


def test_unkeyed_list_unchanged_is_walked_by_position() -> None:
    raw = {"items": [{"y": 1}]}
    base, cur = Outer.model_validate(raw), Outer.model_validate(raw)
    cur.items[0].x = 0
    assert lossy(base, cur) == ["items[#0].x"]


def test_item_whose_key_changed_is_not_paired() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.segments[0].segment.name = "Z"
    cur.segments[0].rules[0].port = 0
    assert lossy(base, cur) == []


def test_lossy_and_carry_pair_by_alt_key() -> None:
    raw = {"rules": [{"name": "a", "rid": "1"}]}
    base, cur = Rs.model_validate(raw), Rs.model_validate(raw)
    cur.rules[0].name = "b"
    cur.rules[0].port = 0  # the default, and the document has no key for it
    assert lossy(base, cur) == ["rules[a].port"]


def test_a_default_assigned_beside_a_removed_same_named_item_is_lossy() -> None:
    raw = {
        "rules": [
            {"name": "a", "rid": "1"},
            {"name": "a", "rid": "2"},
            {"name": "b", "rid": "3"},
        ]
    }
    base, cur = Rs.model_validate(raw), Rs.model_validate(raw)
    del cur.rules[1]
    cur.rules[0].port = 0  # the default, and the document has no key for it
    cur.rules[1].port = 0
    assert lossy(base, cur) == ["rules[#0].port", "rules[b].port"]


class Gen(VcoModel):
    name: str
    gid: uuid.UUID = Field(default_factory=uuid.uuid4)  # made anew by each parse
    note: str = ""
    port: int = 0


class Gens(VcoModel):
    rules: Annotated[list[Gen], KeyField("name", alt="gid")] = Field(
        default_factory=list
    )


def test_a_generated_alt_key_carried_by_position_does_not_pair_items() -> None:
    # Two items of one name and no ID: rebase writes the changed list whole, so
    # the assignment inside it is kept. The IDs that carrying copies over by
    # position must not pair the items as if the document had them.
    raw = {"rules": [{"name": "dup", "note": "a"}, {"name": "dup", "note": "b"}]}
    base, cur = Gens.model_validate(raw), Gens.model_validate(raw)
    cur.rules.reverse()
    cur.rules[0].port = 0  # the default, and the document has no key for it
    before, after = dump(base), dump(cur)
    carry_unset_defaults(base, cur, before, after)
    assert find_lossy_assignments(base, cur, before, after) == []


def test_dumps_that_do_not_line_up_with_the_model_are_not_walked() -> None:
    base, cur = Root.model_validate(RAW), Root.model_validate(RAW)
    cur.segments[0].rules[0].port = 0
    assert find_lossy_assignments(base, cur, {}, {}) == []
    wrong = {"segments": [dump(base)["segments"], "extra"]}
    assert find_lossy_assignments(base, cur, wrong, wrong) == []


# --- fields that are absent at the config level ----------------------------

PROFILE = ConfigContext.PROFILE
EDGE = ConfigContext.EDGE


class Section(VcoModel):
    override: Annotated[bool, OverrideFlag] = True
    value: int = 0
    note: Annotated[str, EdgeOnly] = ""


class Holder(VcoModel):
    section: Section | MISSING = MISSING
    items: Annotated[list[Section], KeyField("note")] = Field(default_factory=list)
    plain: list[Section] = Field(default_factory=list)


def lossy_at(level: ConfigContext, base: VcoModel, cur: VcoModel) -> list[Path]:
    def at_level(m: VcoModel) -> dict[str, object]:
        return m.model_dump(mode="json", by_alias=True, context={"config_level": level})

    return find_lossy_assignments(base, cur, at_level(base), at_level(cur), level)


def test_an_override_flag_the_level_omits_is_not_the_callers_assignment() -> None:
    base, cur = (
        Section.model_validate({"value": 1}),
        Section.model_validate({"value": 1}),
    )
    cur.value = 2
    cur.override = True  # what merge_patch does when a sibling changes
    assert lossy_at(PROFILE, base, cur) == []


def test_an_override_flag_the_level_keeps_is_still_checked() -> None:
    base, cur = (
        Section.model_validate({"value": 1}),
        Section.model_validate({"value": 1}),
    )
    cur.override = True  # the default, and the document has no key for it
    assert lossy_at(EDGE, base, cur) == ["override"]


def test_a_change_to_a_field_the_level_omits_is_lost_and_reported() -> None:
    base, cur = Section.model_validate({}), Section.model_validate({})
    cur.note = "x"
    assert lossy_at(PROFILE, base, cur) == ["note"]


def test_a_field_the_level_omits_that_did_not_change_is_not_reported() -> None:
    base, cur = (
        Section.model_validate({"note": "n"}),
        Section.model_validate({"note": "n"}),
    )
    cur.value = 3
    assert lossy_at(PROFILE, base, cur) == []


def test_a_nested_value_is_compared_by_data_not_by_config_level() -> None:
    raw = {"items": [{"note": "n", "value": 1}]}
    base, cur = Holder.model_validate(raw), Holder.model_validate(raw)
    _ = cur.for_edge()  # the baseline has no level; the data are the same
    cur.items[0].value = 2
    assert lossy_at(EDGE, base, cur) == []


def test_the_level_defaults_to_the_level_of_the_model() -> None:
    base, cur = Section.model_validate({}), Section.model_validate({})
    _ = cur.for_profile()
    cur.note = "x"
    assert find_lossy_assignments(base, cur, dump(base), dump(cur)) == ["note"]


def test_is_override_flag_follows_keyed_lists_only() -> None:
    assert is_override_flag(Section, Path.parse("override"))
    assert not is_override_flag(Section, Path.parse("value"))
    assert is_override_flag(Holder, Path.parse("section.override"))
    assert is_override_flag(Holder, Path.parse("items[n].override"))
    assert is_override_flag(Holder, Path.parse("items[#0].override"))
    assert not is_override_flag(Holder, Path.parse("plain[#0].override"))
    assert not is_override_flag(Holder, Path.parse("nothing.override"))


class Tagged(VcoModel):
    tag: uuid.UUID = Field(default_factory=uuid.uuid4)  # made anew by each parse


class Tagging(VcoModel):
    mine: Annotated[Tagged, EdgeOnly] = Field(default_factory=Tagged)


def test_a_default_generated_per_parse_in_a_field_the_level_omits_is_not_a_change() -> (
    None
):
    base, cur = Tagging.model_validate({}), Tagging.model_validate({})
    assert base.mine.tag != cur.mine.tag
    assert lossy_at(PROFILE, base, cur) == []


class Filtered(VcoModel):
    ids: Annotated[tuple[str, ...] | list[str], EdgeOnly] = ("sameAsOutbound",)


def test_a_list_equal_to_a_held_tuple_in_a_field_the_level_omits_is_not_a_change() -> (
    None
):
    base, cur = Filtered.model_validate({}), Filtered.model_validate({})
    cur.ids = ["sameAsOutbound"]  # a patch validates the tuple's JSON to a list
    assert lossy_at(PROFILE, base, cur) == []
    cur.ids = ["other"]
    assert lossy_at(PROFILE, base, cur) == ["ids"]
