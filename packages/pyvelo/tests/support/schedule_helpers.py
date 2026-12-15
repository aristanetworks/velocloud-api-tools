from pyvelo.config.defaults import with_defaults
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.read import Observation


def observed(docs: Documents) -> dict[ResourceKey, Observation]:
    return {
        key: Observation(value, {})
        for key, value in with_defaults(docs, {}).resources()
    }
