"""Text of the VCO made safe to show on one line."""


def printable(text: str) -> str:
    """*text* with its line breaks, escape sequences and the like escaped."""
    return "".join(
        one if one.isprintable() else one.encode("unicode_escape").decode()
        for one in text
    )
