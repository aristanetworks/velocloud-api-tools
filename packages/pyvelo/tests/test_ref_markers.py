"""``RefOnly``, the marker of a field that stands for a ref row."""

import copy
import json
import uuid
from typing import Annotated, ClassVar, Literal
from uuid import UUID

from pydantic import MISSING, ConfigDict, Field
from pyvelo.core import (
    ConfigContext,
    RefOnly,
    VcoModel,
    get_ref_only,
)
from pyvelo.core.base import (
    _REF_FILLING_HOOKS,  # pyright: ignore[reportPrivateUsage]
)
from pyvelo.core.fields import ref_only_defaults

DNS_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
DNS_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"


class Stub(VcoModel):
    ref: Literal["deviceSettings:authentication", "other"] | MISSING = MISSING
    note: str = ""
    service: Annotated[
        uuid.UUID | None | MISSING, RefOnly(default="deviceSettings:authentication")
    ] = MISSING


class NoDefaultStub(VcoModel):
    ref: str | MISSING = MISSING
    service: Annotated[uuid.UUID | None | MISSING, RefOnly()] = MISSING


class RefLess(VcoModel):
    service: Annotated[
        uuid.UUID | None | MISSING, RefOnly(default="deviceSettings:authentication")
    ] = MISSING


class Holder(VcoModel):
    stub: Stub | MISSING = MISSING
    stubs: list[Stub] = Field(default_factory=list)


class SubStub(Stub):
    extra_note: str = ""


class Plain(VcoModel):
    note: str = ""


class KeepsExtras(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")
    ref: str | MISSING = MISSING
    service: Annotated[uuid.UUID | None | MISSING, RefOnly()] = MISSING


def dump(model: VcoModel) -> dict[str, object]:
    return model.model_dump(mode="json", by_alias=True)


def test_a_ref_only_field_is_not_dumped() -> None:
    stub = Stub(service=UUID(DNS_A))
    assert stub.service == UUID(DNS_A)
    assert "service" not in stub.model_dump(by_alias=True)
    assert "service" not in stub.model_dump()
    assert "service" not in dump(stub)


def test_a_ref_only_field_is_not_in_a_compact_dump() -> None:
    stub = Stub(note="n")
    stub.service = UUID(DNS_A)
    compact = stub.model_dump(context={"compact": True}, by_alias=True)
    assert compact == {"ref": "deviceSettings:authentication", "note": "n"}


def test_a_ref_only_field_is_not_in_a_dump_at_a_config_level() -> None:
    stub = Stub()
    stub.service = UUID(DNS_A)
    context = {"config_level": ConfigContext.EDGE}
    assert "service" not in stub.model_dump(by_alias=True, context=context)


def test_a_ref_only_key_in_the_input_is_not_read() -> None:
    stub = Stub.model_validate({"ref": "other", "service": DNS_A})
    assert stub.service is MISSING
    assert "service" not in (stub.model_extra or {})
    assert "service" not in stub.model_fields_set
    assert stub.ref == "other"


def test_a_ref_only_key_is_not_kept_as_an_extra_by_a_model_that_keeps_extras() -> None:
    kept = KeepsExtras.model_validate({"service": DNS_A, "other": 1})
    assert kept.service is MISSING
    assert kept.model_extra == {"other": 1}


def test_a_ref_only_key_of_any_type_is_not_read() -> None:
    # Not even an invalid value is an error: the key is not read.
    assert Stub.model_validate({"service": "not a uuid"}).service is MISSING
    assert Stub.model_validate({"service": None}).service is MISSING


def test_a_constructor_keyword_sets_a_ref_only_field_and_fills_the_ref() -> None:
    stub = Stub(service=UUID(DNS_A))
    assert stub.service == UUID(DNS_A)
    assert stub.ref == "deviceSettings:authentication"
    assert "service" in stub.model_fields_set


def test_a_constructor_keyword_keeps_a_ref_that_is_given() -> None:
    stub = Stub(ref="other", service=UUID(DNS_A), note="n")
    assert (stub.ref, stub.service, stub.note) == ("other", UUID(DNS_A), "n")


def test_a_constructor_keyword_of_the_wire_name_sets_it_too() -> None:

    class Renamed(VcoModel):
        ref: str | MISSING = MISSING
        owner_service: Annotated[uuid.UUID | None | MISSING, RefOnly(default="x")] = (
            MISSING
        )

    by_wire_name: dict[str, object] = {"ownerService": UUID(DNS_A)}
    assert Renamed(**by_wire_name).owner_service == UUID(DNS_A)  # pyright: ignore[reportArgumentType]
    assert Renamed(owner_service=UUID(DNS_A)).ref == "x"


def test_a_constructor_keyword_of_none_is_no_row() -> None:
    stub = Stub(service=None)
    assert stub.service is None
    assert stub.ref is MISSING


def test_a_subclass_constructor_takes_the_keyword() -> None:
    assert SubStub(service=UUID(DNS_A)).ref == "deviceSettings:authentication"


def test_validated_input_does_not_read_a_ref_only_key() -> None:
    assert Stub.model_validate({"service": DNS_A}).service is MISSING


def test_a_parent_validated_from_data_does_not_read_a_ref_only_key() -> None:
    holder = Holder.model_validate(
        {"stub": {"service": DNS_A}, "stubs": [{"service": DNS_B}]}
    )
    assert isinstance(holder.stub, Stub)
    assert holder.stub.service is MISSING
    assert holder.stub.ref is MISSING
    assert holder.stubs[0].service is MISSING


def test_setting_a_value_fills_a_missing_ref_with_the_default() -> None:
    stub = Stub()
    stub.service = UUID(DNS_A)
    assert stub.ref == "deviceSettings:authentication"
    assert "ref" in stub.model_fields_set


def test_setting_a_value_keeps_a_ref_that_is_there() -> None:
    stub = Stub(ref="other")
    stub.service = UUID(DNS_A)
    assert stub.ref == "other"


def test_clearing_to_none_does_not_set_the_ref() -> None:
    stub = Stub()
    stub.service = None
    assert stub.ref is MISSING


def test_setting_missing_does_not_set_the_ref() -> None:
    stub = Stub()
    stub.service = MISSING
    assert stub.ref is MISSING


def test_a_ref_only_field_with_no_default_leaves_the_ref() -> None:
    stub = NoDefaultStub()
    stub.service = UUID(DNS_A)
    assert stub.ref is MISSING


def test_a_model_with_no_ref_field_has_nothing_to_fill() -> None:
    model = RefLess()
    model.service = UUID(DNS_A)
    assert model.service == UUID(DNS_A)


def test_a_subclass_of_a_model_with_a_ref_only_field_fills_the_ref_too() -> None:
    sub = SubStub()
    sub.service = UUID(DNS_A)
    assert sub.ref == "deviceSettings:authentication"
    assert "service" not in dump(sub)


def test_a_ref_only_field_survives_a_copy_and_a_deep_copy_is_assignable() -> None:
    stub = Stub()
    stub.service = UUID(DNS_A)
    assert copy.deepcopy(stub).service == UUID(DNS_A)
    assert stub.model_copy().service == UUID(DNS_A)


def test_object_setattr_sets_a_ref_only_field_without_the_hook() -> None:
    stub = Stub()
    object.__setattr__(stub, "service", UUID(DNS_A))
    assert stub.service == UUID(DNS_A)
    assert stub.ref is MISSING
    assert "service" not in stub.model_fields_set
    assert "ref" not in stub.model_fields_set


def test_the_ref_only_defaults_of_a_class() -> None:
    assert ref_only_defaults(Stub) == {"service": "deviceSettings:authentication"}
    assert ref_only_defaults(SubStub) == ref_only_defaults(Stub)
    assert ref_only_defaults(NoDefaultStub) == {"service": None}
    assert ref_only_defaults(Plain) == {}


def test_a_class_with_no_ref_only_field_keeps_the_plain_hooks() -> None:
    assert Plain.__setattr__ is VcoModel.__setattr__
    assert Plain.__init__ not in _REF_FILLING_HOOKS
    assert Plain.model_post_init not in _REF_FILLING_HOOKS
    assert Stub.__init__ in _REF_FILLING_HOOKS
    assert Stub.__setattr__ in _REF_FILLING_HOOKS
    assert Stub.model_post_init in _REF_FILLING_HOOKS


def test_the_marker_is_found_on_the_field() -> None:
    assert get_ref_only(Stub.model_fields["service"]) == RefOnly(
        default="deviceSettings:authentication"
    )
    assert get_ref_only(Stub.model_fields["note"]) is None


def test_a_subclass_validated_from_data_does_not_read_a_ref_only_key() -> None:
    sub = SubStub.model_validate({"service": DNS_A})
    assert sub.service is MISSING
    assert sub.ref is MISSING
    assert "service" not in sub.model_fields_set
    assert SubStub.model_validate_json(f'{{"service": "{DNS_A}"}}').service is MISSING


def test_a_subclass_inside_a_parent_validated_from_data_does_not_read_the_key() -> None:
    class SubHolder(VcoModel):
        sub: SubStub | MISSING = MISSING
        subs: list[SubStub] = Field(default_factory=list)

    data = {"sub": {"service": DNS_A}, "subs": [{"service": DNS_A}]}
    for holder in (
        SubHolder.model_validate(data),
        SubHolder.model_validate_json(json.dumps(data)),
    ):
        assert isinstance(holder.sub, SubStub)
        assert holder.sub.service is MISSING
        assert holder.sub.ref is MISSING
        assert holder.subs[0].service is MISSING
        assert holder.subs[0].ref is MISSING


def test_validated_json_does_not_read_a_ref_only_key() -> None:
    assert Stub.model_validate_json(f'{{"service": "{DNS_A}"}}').service is MISSING


def test_the_constructor_hook_does_not_make_pydantic_validate_through_init() -> None:
    assert not Stub.__pydantic_custom_init__
    assert not SubStub.__pydantic_custom_init__
