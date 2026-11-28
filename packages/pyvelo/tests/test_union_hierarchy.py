"""The kinds of an item share their common fields through a base class.

A change of kind keeps the fields the nearest common base of the two kinds
declares (``pyvelo.core.kinds``). A field each kind declares for itself is
dropped on a change, so a field that means the same in both belongs on the
base. Each field two members of a union of models both declare, and their
common base does not, is listed here with the reason it stays where it is.
"""

from pydantic.fields import FieldInfo
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleBase,
    ControlPlaneConfigurationModule,
    DeviceSettingsConfigurationModule,
    FirewallConfigurationModule,
    GenericConfigurationModule,
    QosConfigurationModule,
    WanConfigurationModule,
)
from pyvelo.core import VcoModel
from pyvelo.core.base import (
    _field_model_types,  # pyright: ignore[reportPrivateUsage]
    list_item_type,
)
from pyvelo.core.kinds import common_base
from pyvelo.core.layers import Composed, Edge, Effective, Profile
from pyvelo.core.walk import models_below

TYPES_DIFFER = "the two declarations take other values"
DISCRIMINATOR = "it tells the kinds apart: each kind takes its own value"

ALLOWED: dict[tuple[str, str, str], str] = {
    # An SFP port of each kind: sfp_type is its kind.
    ("RoutedInterfaceSfpStandard", "RoutedInterfaceSfpDsl", "sfp_type"): DISCRIMINATOR,
    ("RoutedInterfaceSfpStandard", "RoutedInterfaceSfpGpon", "sfp_type"): DISCRIMINATOR,
    ("RoutedInterfaceSfpDsl", "RoutedInterfaceSfpGpon", "sfp_type"): DISCRIMINATOR,
    # A LAG and a GE or SFP port: an interface's name sets its kind, so no
    # change makes one the other, and the one base they share is also the
    # cellular and USB interfaces', which have no modem.
    ("RoutedInterfaceGe", "RoutedInterfaceLag", "evdsl_modem_attached"): (
        "a LAG never changes kind to or from a port; a base for it would hold "
        "this field alone"
    ),
    ("RoutedInterfaceSfpStandard", "RoutedInterfaceLag", "evdsl_modem_attached"): (
        "a LAG never changes kind to or from a port; a base for it would hold "
        "this field alone"
    ),
    ("RoutedInterfaceSfpDsl", "RoutedInterfaceLag", "evdsl_modem_attached"): (
        "a LAG never changes kind to or from a port; a base for it would hold "
        "this field alone"
    ),
    ("RoutedInterfaceSfpGpon", "RoutedInterfaceLag", "evdsl_modem_attached"): (
        "a LAG never changes kind to or from a port; a base for it would hold "
        "this field alone"
    ),
    ("CssConfigGre", "CssConfigZscalerIpsec", "tunneling_protocol"): DISCRIMINATOR,
    ("CssConfigGre", "CssConfigGenericIpsec", "tunneling_protocol"): DISCRIMINATOR,
    (
        "CssConfigZscalerIpsec",
        "CssConfigGenericIpsec",
        "authentication_algorithm",
    ): TYPES_DIFFER + " (MD5 is generic IPsec's alone)",
    ("CssConfigZscalerIpsec", "CssConfigGenericIpsec", "ike_proposal"): (
        TYPES_DIFFER + " (each kind has its own IKE proposal model)"
    ),
    ("NsdEdgeRoute", "NsdVcgRoute", "nsd_type"): DISCRIMINATOR,
    ("LanWiredInterface", "LanWirelessInterface", "type_"): DISCRIMINATOR,
    ("AdslSettings", "VdslSettings", "mode"): DISCRIMINATOR,
    ("AdslSettings", "VdslSettings", "properties"): (
        TYPES_DIFFER + " (ADSL2 and VDSL2 properties have no field in common)"
    ),
}


def module_models() -> dict[type[VcoModel], None]:
    """Every model class a configuration module of any layer can hold."""
    modules: list[type[ConfigurationModuleBase]] = [
        ControlPlaneConfigurationModule,
        DeviceSettingsConfigurationModule,
        WanConfigurationModule,
        GenericConfigurationModule,
        QosConfigurationModule[Edge],
        QosConfigurationModule[Profile],
        QosConfigurationModule[Effective],
        QosConfigurationModule[Composed],
        FirewallConfigurationModule[Edge],
        FirewallConfigurationModule[Profile],
        FirewallConfigurationModule[Effective],
        FirewallConfigurationModule[Composed],
    ]
    found: dict[type[VcoModel], None] = {}
    for module in modules:
        found.update(dict.fromkeys(models_below(module)))
    return found


def union_members(field_info: FieldInfo) -> tuple[type[VcoModel], ...]:
    """The members of the union of models a field or its list's items are, else ()."""
    item_type = list_item_type(field_info)
    if item_type is not None:
        return item_type.variants if len(item_type.variants) > 1 else ()
    members = _field_model_types(field_info)
    return members if len(members) > 1 else ()


def duplicated_fields() -> dict[tuple[str, str, str], None]:
    """Each field two members of a union declare and their common base does not."""
    unions: dict[tuple[type[VcoModel], ...], None] = {}
    for model_cls in module_models():
        for field_info in model_cls.model_fields.values():
            if members := union_members(field_info):
                unions[members] = None
    found: dict[tuple[str, str, str], None] = {}
    for members in unions:
        for index, a in enumerate(members):
            for b in members[index + 1 :]:
                base = common_base(a, b)
                for name in a.model_fields:
                    if name in b.model_fields and name not in base.model_fields:
                        found[a.__name__, b.__name__, name] = None
    return found


def test_the_census_finds_the_unions_of_the_modules() -> None:
    names = {a for a, _, _ in duplicated_fields()} | {
        b for _, b, _ in duplicated_fields()
    }
    assert {"RoutedInterfaceSfpGpon", "NsdEdgeRoute", "AdslSettings"} <= names


def test_every_union_of_models_shares_its_common_fields_through_a_base() -> None:
    assert sorted(duplicated_fields()) == sorted(ALLOWED)
