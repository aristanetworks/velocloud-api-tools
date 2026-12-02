WRITE_VERBS = ("update", "insert", "delete", "enable", "disable")


def is_write(method: str) -> bool:
    return method.rpartition("/")[2].startswith(WRITE_VERBS)
