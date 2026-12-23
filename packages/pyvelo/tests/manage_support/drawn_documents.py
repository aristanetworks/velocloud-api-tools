from pathlib import PurePosixPath

from config_strategies import Drawn
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey, Target


def as_documents(target: Target, drawn: Drawn) -> Documents:
    files = {
        ResourceKey("Profile", drawn.profile.name): PurePosixPath(
            f"profiles/{drawn.profile.name}.yaml"
        )
    }
    files.update(
        {
            ResourceKey("Edge", e.name): PurePosixPath(f"edges/{e.name}.yaml")
            for e in drawn.edges
        }
    )
    files.update(
        {
            ResourceKey("AddressGroup", g.name): PurePosixPath(
                f"objects/address-groups/{g.name}.yaml"
            )
            for g in drawn.address_groups
        }
    )
    files.update(
        {
            ResourceKey("ServiceGroup", g.name): PurePosixPath(
                f"objects/service-groups/{g.name}.yaml"
            )
            for g in drawn.service_groups
        }
    )
    return Documents(
        target=target,
        address_groups={g.name: g for g in drawn.address_groups},
        service_groups={g.name: g for g in drawn.service_groups},
        profiles={drawn.profile.name: drawn.profile},
        edges={e.name: e for e in drawn.edges},
        files=files,
    )
