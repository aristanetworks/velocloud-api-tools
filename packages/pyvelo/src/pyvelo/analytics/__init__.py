"""VCO analytics as ``MetricFrame`` tables over Polars.

Needs the ``analytics`` extra (polars and pyarrow); importing the package without
it raises ``ModuleNotFoundError``. ``Analytics`` holds the calls, and the enums and
filter schemas its parameters take are re-exported here. Each frame's ``meta``
describes it; ``pyvelo.analytics.meta`` defines the terms it uses.
"""

import importlib.util

if not all(importlib.util.find_spec(m) for m in ("polars", "pyarrow")):
    raise ModuleNotFoundError(
        "pyvelo.analytics requires polars and pyarrow; "
        "install them with: pip install 'pyvelo[analytics]'",
        name="pyarrow" if importlib.util.find_spec("polars") else "polars",
    )

from pyvelo.analytics.analytics import Analytics
from pyvelo.analytics.enums import (
    EnterpriseFirewallType,
    FirewallType,
    FlowGroupBy,
    FlowMetric,
)
from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import (
    FRAME_FORMAT,
    Agg,
    ColumnMeta,
    Direction,
    Facets,
    FrameMeta,
    Kind,
    Role,
    Severity,
    Source,
    Stage,
    Stat,
    Unit,
    Vantage,
    VantageEntity,
    source_params,
)
from pyvelo.client.enums.edge import (
    ActivationState,
    EdgeServiceState,
    EdgeState,
    HaState,
    SortDirection,
)
from pyvelo.client.enums.event import EventSeverity, EventType
from pyvelo.client.enums.metrics import FilterFieldOperator, FlowFilterField
from pyvelo.client.enums.monitoring import (
    DegradationDetailsSortAttribute,
    DegradationViewBy,
    DegradationWith,
)
from pyvelo.client.schemas.event import (
    EnterpriseEventStringValueFilter,
    EventSorting,
)
from pyvelo.client.schemas.metrics import EnterpriseFlowMetricsFilter
from pyvelo.client.schemas.monitoring import DegradationDetailsSortItem

__all__ = [
    "FRAME_FORMAT",
    "ActivationState",
    "Agg",
    "Analytics",
    "ColumnMeta",
    "DegradationDetailsSortAttribute",
    "DegradationDetailsSortItem",
    "DegradationViewBy",
    "DegradationWith",
    "Direction",
    "EdgeServiceState",
    "EdgeState",
    "EnterpriseEventStringValueFilter",
    "EnterpriseFirewallType",
    "EnterpriseFlowMetricsFilter",
    "EventSeverity",
    "EventSorting",
    "EventType",
    "Facets",
    "FilterFieldOperator",
    "FirewallType",
    "FlowFilterField",
    "FlowGroupBy",
    "FlowMetric",
    "FrameMeta",
    "HaState",
    "Kind",
    "MetricFrame",
    "Role",
    "Severity",
    "SortDirection",
    "Source",
    "Stage",
    "Stat",
    "Unit",
    "Vantage",
    "VantageEntity",
    "source_params",
]
