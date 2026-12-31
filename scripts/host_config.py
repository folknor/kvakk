"""What the scripts that write a config share: host names and TOML strings."""

import json
import re


def host_key(name: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", name) or name.startswith("-") or name.endswith("-"):
        raise ValueError("invalid host name")
    return name.lower()


def toml_string(value: str) -> str:
    """A string plain where nothing in it needs escaping, else literal if it can be."""
    # A JSON string is a TOML basic string but for DEL, which TOML wants escaped.
    basic = json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")
    if basic != f'"{value}"' and "'" not in value and value.isprintable():
        return f"'{value}'"
    return basic
