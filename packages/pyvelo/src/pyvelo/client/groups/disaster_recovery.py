"""Operations for disaster_recovery."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import SYSTEM_STATUS_READ
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.replication import (
    GetReplicationBlob,
    GetReplicationStatus,
    ReplicationBlobResult,
    ReplicationStatusResult,
)
from pyvelo.client.tags import SYSTEM


@final
class DisasterRecoveryGroup(Group):
    """The disaster_recovery operations."""

    get_replication_status = Call(
        method="disasterRecovery/getReplicationStatus",
        request=GetReplicationStatus,
        attributes=SYSTEM_STATUS_READ,
        tags=frozenset({SYSTEM}),
        result=ReplicationStatusResult,
    )
    """Check replication state and lag. Options include client contact counts,
    transition history and storage information.
    """

    get_replication_blob = Call(
        method="disasterRecovery/getReplicationBlob",
        request=GetReplicationBlob,
        attributes=SYSTEM_STATUS_READ,
        tags=frozenset({SYSTEM}),
        result=ReplicationBlobResult,
    )
    """Fetch the replication connection settings for manual standby configuration when
    the active VCO was configured with autoConfigStandby disabled.
    """
