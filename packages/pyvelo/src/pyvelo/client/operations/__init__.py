"""The operation mixins that make up ``VcoClientProtocol``, one per VCO API area.

Each mixin's methods send one kind of portal request through the client's
``portal`` methods and return its typed result.
"""

from pyvelo.client.operations._tagging import vco_method_of
from pyvelo.client.operations.alert import AlertMixin
from pyvelo.client.operations.branding import BrandingMixin
from pyvelo.client.operations.composite_role import CompositeRoleMixin
from pyvelo.client.operations.configuration import ConfigurationMixin
from pyvelo.client.operations.diagnostic_bundles import DiagnosticBundlesMixin
from pyvelo.client.operations.disaster_recovery import DisasterRecoveryMixin
from pyvelo.client.operations.edge import EdgeMixin
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.client.operations.enterprise_proxy import EnterpriseProxyMixin
from pyvelo.client.operations.event import EventMixin
from pyvelo.client.operations.firewall import FirewallMixin
from pyvelo.client.operations.functional_role import FunctionalRoleMixin
from pyvelo.client.operations.gateway import GatewayMixin
from pyvelo.client.operations.generic import GenericMixin
from pyvelo.client.operations.license import LicenseMixin
from pyvelo.client.operations.metrics import MetricsMixin
from pyvelo.client.operations.migration import MigrationMixin
from pyvelo.client.operations.monitoring import MonitoringMixin
from pyvelo.client.operations.network import NetworkMixin
from pyvelo.client.operations.pki import PkiMixin
from pyvelo.client.operations.role import RoleMixin
from pyvelo.client.operations.service import ServiceMixin
from pyvelo.client.operations.software_update import SoftwareUpdateMixin
from pyvelo.client.operations.system import SystemMixin
from pyvelo.client.operations.websocket import RemoteDiagnosticsMixin

__all__ = [
    "AlertMixin",
    "BrandingMixin",
    "CompositeRoleMixin",
    "ConfigurationMixin",
    "DiagnosticBundlesMixin",
    "DisasterRecoveryMixin",
    "EdgeMixin",
    "EnterpriseMixin",
    "EnterpriseProxyMixin",
    "EventMixin",
    "FirewallMixin",
    "FunctionalRoleMixin",
    "GatewayMixin",
    "GenericMixin",
    "LicenseMixin",
    "MetricsMixin",
    "MigrationMixin",
    "MonitoringMixin",
    "NetworkMixin",
    "PkiMixin",
    "RemoteDiagnosticsMixin",
    "RoleMixin",
    "ServiceMixin",
    "SoftwareUpdateMixin",
    "SystemMixin",
    "vco_method_of",
]
