import dataclasses
import json
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from pyvelo.client.availability import method_availability, parse_vco_version
from pyvelo.client.operations._tagging import vco_method
from pyvelo.client.schemas.system import VersionInfoResult
from pyvelo.core.versions import (
    EVERY_VERSION,
    Availability,
    FeatureRelease,
    VcoVersion,
    VcoVersionError,
)
from pyvelo.frames.availability import (
    ArgumentDependentReadError,
    read_availability,
    reader_availability,
)
from pyvelo.frames.declarations import LINK_INSIGHTS_OVERVIEW, Calls
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import READS, FrameReader

RECORDED = Path(__file__).parent / "data" / "version_info"
V7_0_0 = FeatureRelease(7, 0, 0)
V7_0_1 = FeatureRelease(7, 0, 1)
LINK_INSIGHTS_METHODS = [
    "monitoring/getLinkInsightsOverviewInfo",
    "monitoring/getLinkFlapSummary",
    "monitoring/getLinkDegradationSummary",
    "monitoring/getLinkDegradationDetails",
]
LINK_INSIGHTS = Availability(since=V7_0_0)
INTERFACES = Availability(since=FeatureRelease(6, 4))
BOUNDED_READS = {
    "get_edge_interface_metrics": INTERFACES,
    "get_edge_interface_series": INTERFACES,
    "get_link_insights_overview": LINK_INSIGHTS,
    "get_link_degradation_summary": LINK_INSIGHTS,
    "get_link_degradation_series": LINK_INSIGHTS,
    "get_link_flap_summary": LINK_INSIGHTS,
    "get_link_flap_series": LINK_INSIGHTS,
    "collect_link_degradation_details": LINK_INSIGHTS,
}
ARGUMENT_DEPENDENT_READS = {
    "get_edge_flow_metrics",
    "get_edge_flow_series",
    "get_nsd_tunnel_metrics",
    "get_edge_firewall_metrics",
    "get_enterprise_firewall_metrics",
    "collect_edges",
}


def _recorded(name: str) -> VersionInfoResult:
    return VersionInfoResult.model_validate(
        json.loads((RECORDED / name).read_text(encoding="utf-8"))
    )


@pytest.mark.parametrize(
    ("answer", "version"),
    [
        ("6.1.3.13.json", VcoVersion(6, 1, 3, 13, "")),
        ("6.4.2.18.json", VcoVersion(6, 4, 2, 18, "")),
        ("7.0.1.2.json", VcoVersion(7, 0, 1, 2, "")),
    ],
)
def test_a_recorded_answer_parses_to_its_version(
    answer: str, version: VcoVersion
) -> None:
    assert parse_vco_version(_recorded(answer)) == version


@pytest.mark.parametrize("text", ["7.0.1.1M", "7.0.1.0F", "6.4.2.1", "10.12.3.40F"])
def test_a_version_reads_back_as_written(text: str) -> None:
    assert str(VcoVersion.parse(text)) == text


@pytest.mark.parametrize(
    "text", ["7.0.1", "7.0.1.2X", "7.0.1.2m", "v7.0.1.2", "", "6.4.2.1M", "6.4.0.0F"]
)
def test_a_malformed_version_is_refused(text: str) -> None:
    with pytest.raises(VcoVersionError):
        _ = VcoVersion.parse(text)


def test_an_answer_without_a_version_is_refused() -> None:
    with pytest.raises(VcoVersionError, match="holds no version"):
        _ = parse_vco_version(VersionInfoResult(build="R7012"))


@pytest.mark.parametrize(
    ("since", "removed_in", "version", "included"),
    [
        (V7_0_0, None, "6.4.3.0", False),
        (V7_0_0, None, "7.0.0.0F", True),
        (V7_0_0, None, "7.0.0.3", True),
        (V7_0_1, None, "7.0.0.5F", False),
        (V7_0_1, None, "7.0.1.2", True),
        (V7_0_1, None, "7.0.1.1M", False),
        (V7_0_1, None, "7.0.2.1M", True),
        (FeatureRelease(7, 0, 2), None, "7.0.2.1F", True),
        (FeatureRelease(7, 0, 3), None, "7.0.2.1F", False),
        (FeatureRelease(7, 0, 2), None, "7.0.3.1M", True),
        (FeatureRelease(7, 0, 2), None, "7.0.3.4M", True),
        (FeatureRelease(7, 0, 3), None, "7.0.3.1M", False),
        (FeatureRelease(7, 0, 4), None, "7.0.3.1M", False),
        (V7_0_0, None, "7.1.0.1M", True),
        (None, V7_0_1, "7.0.0.5F", True),
        (None, V7_0_1, "7.0.1.0F", False),
        (None, V7_0_1, "7.0.1.1M", True),
        (None, V7_0_1, "7.0.2.1M", False),
        (FeatureRelease(6, 4), None, "6.4.0.0", True),
        (FeatureRelease(6, 4), None, "6.4.2.1", True),
        (FeatureRelease(6, 4), None, "6.1.5.0", False),
        (None, FeatureRelease(6, 4), "6.4.2.1", False),
        (None, None, "1.0.0.0", True),
    ],
)
def test_includes_takes_since_and_leaves_out_removed_in(
    since: FeatureRelease | None,
    removed_in: FeatureRelease | None,
    version: str,
    included: bool,  # noqa: FBT001 (a parametrized expectation)
) -> None:
    availability = Availability(since, removed_in)
    assert availability.includes(VcoVersion.parse(version)) is included


@pytest.mark.parametrize("removed_in", [V7_0_0, FeatureRelease(6, 4)])
def test_removed_in_at_or_before_since_is_refused_when_declared(
    removed_in: FeatureRelease,
) -> None:
    with pytest.raises(VcoVersionError, match="not after since"):
        _ = vco_method(
            "monitoring/getLinkFlapSummary", since=V7_0_0, removed_in=removed_in
        )


def test_a_feature_release_before_7_has_no_third_number() -> None:
    with pytest.raises(VcoVersionError, match=r"a\.b\.0"):
        _ = FeatureRelease(6, 4, 2)


def test_overlap_takes_the_later_since_and_the_earlier_removed_in() -> None:
    first = Availability(V7_0_0, FeatureRelease(8, 0, 0))
    second = Availability(V7_0_1, FeatureRelease(7, 2, 0))
    assert first.overlap(second) == Availability(V7_0_1, FeatureRelease(7, 2, 0))
    assert first.overlap(EVERY_VERSION) == first


@pytest.mark.parametrize("method", LINK_INSIGHTS_METHODS)
def test_link_insights_methods_are_available_from_7_0_0(method: str) -> None:
    assert method_availability(method) == Availability(since=V7_0_0)


def test_a_method_without_declared_versions_is_in_every_version() -> None:
    assert method_availability("enterprise/getEnterprise") == EVERY_VERSION


def test_a_method_pyvelo_never_sends_is_refused() -> None:
    with pytest.raises(LookupError, match="no VCO method"):
        _ = method_availability("monitoring/getNothing")


def test_a_read_is_available_where_its_methods_are() -> None:
    assert reader_availability(FrameReader.get_link_insights_overview) == Availability(
        since=V7_0_0
    )
    assert reader_availability(FrameReader.get_edge_link_metrics) == EVERY_VERSION


def test_a_read_takes_the_overlap_of_its_methods() -> None:
    decl = dataclasses.replace(
        LINK_INSIGHTS_OVERVIEW,
        calls=Calls(("enterprise/getEnterprise", *LINK_INSIGHTS_METHODS), "one"),
    )
    assert read_availability(decl) == Availability(since=V7_0_0)


def test_reads_whose_methods_depend_on_arguments_have_no_one_availability() -> None:
    assert {n for n, d in READS.items() if d.calls.by_arguments} == (
        ARGUMENT_DEPENDENT_READS
    )
    with pytest.raises(ArgumentDependentReadError):
        _ = reader_availability(FrameReader.get_edge_flow_metrics)


@pytest.mark.parametrize("name", sorted(set(READS) - ARGUMENT_DEPENDENT_READS))
def test_every_other_read_has_its_methods_availability(name: str) -> None:
    expected = BOUNDED_READS.get(name, EVERY_VERSION)
    assert read_availability(READS[name]) == expected


def test_a_choice_of_one_method_is_refused() -> None:
    with pytest.raises(ValueError, match="by_arguments"):
        _ = Calls(("enterprise/getEnterprise",), "one", by_arguments=True)


@pytest.mark.parametrize(
    "read",
    [
        FrameReader.get_edge_interface_metrics,
        FrameReader.get_edge_interface_series,
    ],
)
def test_interface_reads_arrive_in_6_4(read: Callable[..., Awaitable[Frame]]) -> None:
    availability = reader_availability(read)
    assert not availability.includes(parse_vco_version(_recorded("6.1.3.13.json")))
    assert availability.includes(parse_vco_version(_recorded("6.4.2.18.json")))
    assert availability.includes(parse_vco_version(_recorded("7.0.1.2.json")))


@pytest.mark.parametrize("bound", [FeatureRelease(5, 2), FeatureRelease(4, 0)])
def test_a_bound_at_or_before_the_oldest_supported_release_is_refused(
    bound: FeatureRelease,
) -> None:
    with pytest.raises(VcoVersionError, match="every version"):
        _ = Availability(since=bound)
    with pytest.raises(VcoVersionError, match="every version"):
        _ = Availability(removed_in=bound)


def test_a_suffix_before_7_is_refused_when_built() -> None:
    with pytest.raises(VcoVersionError, match="no suffix"):
        _ = VcoVersion(6, 4, 0, 0, "M")


def test_ranges_that_share_no_version_have_no_overlap() -> None:
    with pytest.raises(VcoVersionError, match="share no version"):
        _ = Availability(since=V7_0_0).overlap(
            Availability(removed_in=FeatureRelease(6, 4))
        )
