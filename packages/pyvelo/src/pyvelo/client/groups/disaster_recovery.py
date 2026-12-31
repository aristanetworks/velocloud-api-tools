"""Operations for disaster_recovery."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.replication import (
    GetReplicationBlob,
    GetReplicationStatus,
    ReplicationBlobResult,
    ReplicationStatusResult,
)


@final
class DisasterRecoveryGroup(Group):
    """The disaster_recovery operations."""

    get_replication_status = Call(
        ignores_enterprise=True,
        method="disasterRecovery/getReplicationStatus",
        request=GetReplicationStatus,
        attributes=read("status"),
        result=ReplicationStatusResult,
    )
    """Check replication state and lag. Options include client contact counts,
    transition history and storage information.
    An enterprise's client refuses it.
    """

    get_replication_blob = Call(
        ignores_enterprise=True,
        method="disasterRecovery/getReplicationBlob",
        request=GetReplicationBlob,
        attributes=read("status"),
        result=ReplicationBlobResult,
    )
    """Fetch the replication connection settings for manual standby configuration when
    the active VCO was configured with autoConfigStandby disabled.
    An enterprise's client refuses it.
    """
