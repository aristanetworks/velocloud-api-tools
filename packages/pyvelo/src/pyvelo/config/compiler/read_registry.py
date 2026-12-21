"""Read-only composition for the supported inventory and module families."""

from pyvelo.config.compiler.features.readers import FIREWALL, GROUPS, LAN, SHARED
from pyvelo.config.compiler.keys import Kind
from pyvelo.config.compiler.read_contract import InventoryReader, ReadFeature


def read_features() -> tuple[ReadFeature, ...]:
    """Resolve the configured readers at the application boundary."""
    return SHARED, GROUPS, FIREWALL, LAN


def inventory_reader(kind: Kind) -> InventoryReader:
    """Return the population that backs an authored kind."""
    for feature in read_features():
        for reader in feature.inventory:
            if reader.kind == kind:
                return reader
    raise ValueError("Missing inventory reader")
