"""``OverrideFlag``: a flag that an edge has and a profile does not."""

from typing import Annotated

import pytest
from pyvelo.client.models.configuration.device_settings.lan import (
    EdgeClientVisibility,
    EdgeLanDhcp,
    EdgeManagementTraffic,
    LanInterfaceBase,
    LanNetwork,
    LanOspf,
    LanV6Details,
)
from pyvelo.client.models.configuration.device_settings.root import (
    EdgeZscaler,
    Ntp,
    NtpServer,
)
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceBase,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    SegmentBfd,
    SegmentBgp,
    SegmentCss,
    SegmentDns,
    SegmentEcmp,
    SegmentEdgeDirect,
    SegmentHandoffGateways,
    SegmentMulticast,
    SegmentNat,
    SegmentNetflow,
    SegmentSyslog,
)
from pyvelo.core import ConfigContext, VcoModel
from pyvelo.core.fields import OverrideFlag


class HasOverride(VcoModel):
    override: Annotated[bool, OverrideFlag] = False
    name: str = ""


class InheritsOverride(HasOverride):
    note: str = ""


FLAGGED: tuple[type[VcoModel], ...] = (
    HasOverride,
    InheritsOverride,
    EdgeClientVisibility,
    EdgeLanDhcp,
    EdgeManagementTraffic,
    EdgeZscaler.ZscalerConfig,
    LanInterfaceBase,
    LanNetwork,
    LanOspf,
    LanV6Details,
    Ntp,
    NtpServer,
    RoutedInterfaceBase,
    SegmentBfd,
    SegmentBgp,
    SegmentCss,
    SegmentDns,
    SegmentEcmp,
    SegmentEdgeDirect,
    SegmentHandoffGateways,
    SegmentMulticast,
    SegmentNat,
    SegmentNetflow,
    SegmentSyslog,
)


def _is_present(model: type[VcoModel], name: str, level: ConfigContext) -> bool:
    return next(info.is_present for n, info in model.context(level) if n == name)


@pytest.mark.parametrize("model", FLAGGED)
def test_the_flag_is_an_edges_only(model: type[VcoModel]) -> None:
    assert _is_present(model, "override", ConfigContext.EDGE)
    assert not _is_present(model, "override", ConfigContext.PROFILE)


def test_a_field_without_the_flag_is_at_both_levels() -> None:
    assert _is_present(HasOverride, "name", ConfigContext.EDGE)
    assert _is_present(HasOverride, "name", ConfigContext.PROFILE)


def test_a_subclass_does_not_process_an_inherited_flag_again() -> None:
    inherited = InheritsOverride.model_fields["override"].metadata
    assert len(inherited) == len(HasOverride.model_fields["override"].metadata)
