"""Tests for the KeyField Annotated marker."""

from typing import Annotated

from pydantic import Field
from pyvelo.client.models.configuration.device_settings.segment import SegmentOspf
from pyvelo.core import (
    VcoModel,
)
from pyvelo.core.fields import KeyField, get_key_spec


class SegmentMeta(VcoModel):
    name: str
    segment_id: int = 0


class HasKeyField(VcoModel):
    segments: Annotated[list[SegmentMeta], KeyField("name")] = Field(
        default_factory=list
    )


class HasSegmentMeta(VcoModel):
    meta: SegmentMeta
    value: int = 0


class HasDottedKeyField(VcoModel):
    segments: Annotated[list[HasSegmentMeta], KeyField("meta.name")] = Field(
        default_factory=list
    )


class HasFoldedKeyField(VcoModel):
    segments: Annotated[list[SegmentMeta], KeyField("name", fold_case=True)] = Field(
        default_factory=list
    )


class TestKeyFieldMarker:
    def test_processed_marker_in_metadata(self) -> None:
        fi = HasKeyField.model_fields["segments"]
        spec = get_key_spec(fi)
        assert spec is not None
        assert spec.paths == ("name",)

    def test_nested_key_path(self) -> None:
        fi = HasDottedKeyField.model_fields["segments"]
        spec = get_key_spec(fi)
        assert spec is not None
        assert spec.paths == ("meta.name",)

    def test_fold_case_is_kept_in_the_spec(self) -> None:
        folded = get_key_spec(HasFoldedKeyField.model_fields["segments"])
        exact = get_key_spec(HasKeyField.model_fields["segments"])
        assert folded is not None
        assert exact is not None
        assert folded.fold_case is True
        assert exact.fold_case is False

    def test_model_still_validates_list(self) -> None:
        m = HasKeyField(segments=[SegmentMeta(name="Global", segment_id=0)])
        assert len(m.segments) == 1
        assert m.segments[0].name == "Global"

    def test_model_validates_from_dict(self) -> None:
        m = HasKeyField.model_validate(
            {"segments": [{"name": "Global", "segmentId": 0}]}
        )
        assert m.segments[0].name == "Global"


def test_an_ospf_area_stored_without_a_name_reads_as_the_empty_text() -> None:
    ospf = SegmentOspf.model_validate({"areas": [{"id": 1, "name": "Corp"}, {"id": 2}]})
    assert [area.name for area in ospf.areas] == ["Corp", ""]
