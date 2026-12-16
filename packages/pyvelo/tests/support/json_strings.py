from pyvelo.core.json import Json, is_dict, is_list


def strings(value: Json) -> list[str]:
    if is_dict(value):
        return [*value, *(found for item in value.values() for found in strings(item))]
    if is_list(value):
        return [found for item in value for found in strings(item)]
    return [value] if isinstance(value, str) else []
