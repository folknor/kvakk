"""Receiver host names, shared by the generator and editors."""

import re


def host_key(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", name) or name.startswith("-") or name.endswith("-"):
        raise ValueError("invalid host name")
    return name.lower()
