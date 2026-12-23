"""The ref row families the VCO keeps or makes itself, by ref name."""

from typing import Final

APPEND_ONLY_REF_NAMES: Final = frozenset(
    {"deviceSettings:vnfs:edge", "objectGroup:addressGroup", "objectGroup:portGroup"}
)
"""Ref names whose rows the VCO keeps itself, whether or not a write sends them.

A module save never plans one as removed, never lists one as ``left_out``, and
sends none.
"""

PROCESSOR_REF_NAMES: Final = frozenset(
    {
        "deviceSettings:handOffGateways:gateways",
        "deviceSettings:handOffControllers:gateways",
        "deviceSettings:css:site",
        "deviceSettings:vnfs:edge",
        "deviceSettings:securityVnf:service",
        "deviceSettings:securityVnf:license",
        "deviceSettings:vnfs:vnfImage",
        "deviceSettings:edgeDirectNvs:site",
        "deviceSettings:zscaler:iaasSubscription",
        "deviceSettings:zscaler:mtgreSite",
        "deviceSettings:zscaler:location",
        "deviceSettings:zscaler:subLocation",
        "deviceSettings:wssIntegration",
    }
)
"""Ref names the VCO's inline processors manage.

Their rows are passed through as read and are not compared after the write; a
difference is a server change. ``deviceSettings:vnfs:edge`` is also
append-only, and that wins when the refs to send are built.
"""

REBUILDING_MODULES: Final = frozenset({"deviceSettings", "QOS"})
"""The modules on whose every write the VCO runs those processors."""

REBUILT_REF_NAMES: Final = PROCESSOR_REF_NAMES - APPEND_ONLY_REF_NAMES
"""Ref names whose rows a write of one of ``REBUILDING_MODULES`` makes anew.

Such a write sent with no refs may lose the module's other rows.
"""
