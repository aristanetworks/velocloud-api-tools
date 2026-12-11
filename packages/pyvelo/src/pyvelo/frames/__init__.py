"""VCO monitoring, event and inventory reads as ``Frame`` tables over Polars.

Needs the ``frames`` extra (polars and pyarrow); importing the package without
it raises ``ModuleNotFoundError``. ``FrameReader`` holds the calls, and the enums and
filter schemas its parameters take are re-exported here. Each frame's ``meta``
describes it; ``pyvelo.frames.meta`` defines the terms it uses.
"""

import importlib.util

if not all(importlib.util.find_spec(m) for m in ("polars", "pyarrow")):
    raise ModuleNotFoundError(
        "pyvelo.frames requires polars and pyarrow; "
        "install them with: pip install 'pyvelo[frames]'",
        name="pyarrow" if importlib.util.find_spec("polars") else "polars",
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
from pyvelo.frames.enums import (
    EnterpriseFirewallType,
    FirewallType,
    FlowGroupBy,
    FlowMetric,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import (
    FRAME_FORMAT,
    Agg,
    ColumnMeta,
    Direction,
    Display,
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
from pyvelo.frames.reader import FrameReader

__all__ = [
    "FRAME_FORMAT",
    "ActivationState",
    "Agg",
    "ColumnMeta",
    "DegradationDetailsSortAttribute",
    "DegradationDetailsSortItem",
    "DegradationViewBy",
    "DegradationWith",
    "Direction",
    "Display",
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
    "Frame",
    "FrameMeta",
    "FrameReader",
    "HaState",
    "Kind",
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
