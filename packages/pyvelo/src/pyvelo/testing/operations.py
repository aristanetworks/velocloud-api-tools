"""Operation doubles for clients with in-memory answers."""

from collections.abc import Callable
from functools import partial
from inspect import isfunction
from types import MethodType
from unittest.mock import Mock

from pyvelo.client.endpoints import Declared, Group
from pyvelo.client.groups.configuration import ConfigurationGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.license import LicenseGroup
from pyvelo.client.groups.link_quality_event import LinkQualityEventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.groups.monitoring import MonitoringGroup


class StubRead[**P, T]:
    """An in-memory read that passes choices to its test handler."""

    def __init__(self, handler: Callable[P, T]) -> None:
        """Use *handler* to answer the supplied requests."""
        self.send: Callable[P, T] = handler

    def where(self, **choices: object) -> "StubRead[P, T]":
        """Pass these filter choices to the handler."""
        return StubRead(partial(self.send, **choices))


def bind_handlers(group: Group, handlers: object) -> None:
    """Install matching handlers while keeping unmodified operations available."""
    for name, member in vars(type(group)).items():
        if name.startswith("_") or not (
            isinstance(member, Declared) or isfunction(member)
        ):
            continue
        handler = getattr(handlers, name, None)
        if isinstance(handler, MethodType):
            setattr(
                group,
                name,
                StubRead(handler) if isinstance(member, Declared) else handler,
            )


class _StubGroup[G: Group]:
    def __init__(self, group: type[G]) -> None:
        self.group: type[G] = group

    def __get__(self, instance: object, owner: type) -> G:
        # No transport exists on a partial client. Unstubbed sends must fail.
        group = self.group(Mock(spec_set=[]))
        bind_handlers(group, instance)
        return group


class StubGroups:
    """Expose test handlers through their declared groups and read choices."""

    configuration: _StubGroup[ConfigurationGroup] = _StubGroup(ConfigurationGroup)
    enterprise: _StubGroup[EnterpriseGroup] = _StubGroup(EnterpriseGroup)
    license: _StubGroup[LicenseGroup] = _StubGroup(LicenseGroup)
    link_quality_event: _StubGroup[LinkQualityEventGroup] = _StubGroup(
        LinkQualityEventGroup
    )
    metrics: _StubGroup[MetricsGroup] = _StubGroup(MetricsGroup)
    monitoring: _StubGroup[MonitoringGroup] = _StubGroup(MonitoringGroup)
