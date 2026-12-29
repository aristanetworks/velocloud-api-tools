from collections.abc import Mapping

from pyvelo.core.json import Absent, Json, Value, copy_json, dig, is_dict

type Path = tuple[str, ...]
type Changes = Mapping[Path, Value]


def with_values(row: Mapping[str, Json], changes: Changes) -> dict[str, Json]:
    made = copy_json(dict(row))
    for (*parents, last), value in changes.items():
        holder = dig(made, *parents)
        assert is_dict(holder)
        if isinstance(value, Absent):
            holder.pop(last, None)
        else:
            holder[last] = value
    return made
