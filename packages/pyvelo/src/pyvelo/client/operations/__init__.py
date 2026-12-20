"""The operation mixins that make up ``VcoClientProtocol``, one per VCO API area.

Each mixin's methods send one kind of portal request through the client's
``portal`` methods and return its typed result.
"""

from pyvelo.client.operations._tagging import vco_method_of
from pyvelo.client.operations.configuration import ConfigurationMixin
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.client.operations.enterprise_proxy import EnterpriseProxyMixin
from pyvelo.client.operations.event import EventMixin
from pyvelo.client.operations.firewall import FirewallMixin
from pyvelo.client.operations.generic import GenericMixin
from pyvelo.client.operations.license import LicenseMixin
from pyvelo.client.operations.system import SystemMixin
from pyvelo.client.operations.websocket import RemoteDiagnosticsMixin

__all__ = [
    "ConfigurationMixin",
    "EnterpriseMixin",
    "EnterpriseProxyMixin",
    "EventMixin",
    "FirewallMixin",
    "GenericMixin",
    "LicenseMixin",
    "RemoteDiagnosticsMixin",
    "SystemMixin",
    "vco_method_of",
]
