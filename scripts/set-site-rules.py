#!/usr/bin/env python3
"""Add per-host site rules to config.toml without printing the file.

Usage:
  set-site-rules.py CONFIG ipban HOST PATH
  set-site-rules.py CONFIG known-process HOST PARENT_NAME USER IMAGE COMMAND_LINE

`ipban` sets HOST's `ipban` key, replacing an existing one. It goes right
after the block's `name` line, so it stays ahead of the host's
[[host.known_process]] tables: a plain key written after a sub-table would
belong to that sub-table.

`known-process` appends a [[host.known_process]] table at the end of HOST's
block, unless one with the same command line is already there.

Rewrites CONFIG in place (mode kept). Prints only what it changed, never a
token or any other value from the file.
"""

import os
import sys


def toml_literal(value: str) -> str:
    # A literal string keeps Windows backslashes as written. It cannot hold
    # a single quote or a newline; fall back to a basic string then.
    if "'" not in value and "\n" not in value:
        return "'" + value + "'"
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def host_block(lines: list[str], host: str) -> tuple[int, int] | None:
    """The index of HOST's `name` line and the end of its block."""
    try:
        at = lines.index(f'name = "{host}"')
    except ValueError:
        return None
    # The block, its sub-tables included, ends at the next table header that
    # is not one of this host's sub-tables, or at the end of the file.
    end = next(
        (
            i
            for i in range(at + 1, len(lines))
            if lines[i].startswith("[") and not lines[i].startswith("[[host.")
        ),
        len(lines),
    )
    # Leave blank lines that separate this block from the next where they are.
    while end > at + 1 and lines[end - 1].strip() == "":
        end -= 1
    return at, end


def set_ipban(lines: list[str], host: str, path: str) -> str | None:
    block = host_block(lines, host)
    if block is None:
        return None
    at, end = block
    lines[:] = [l for i, l in enumerate(lines) if not (at < i < end and l.startswith("ipban ="))]
    lines.insert(at + 1, "ipban = " + toml_literal(path))
    return f"{host}: ipban set"


def add_known_process(lines: list[str], host: str, fields: list[str]) -> str | None:
    block = host_block(lines, host)
    if block is None:
        return None
    at, end = block
    keys = ["parent_name", "user", "image", "command_line"]
    command = "command_line = " + toml_literal(fields[3])
    if command in lines[at:end]:
        return f"{host}: known process already present, nothing changed"
    table = ["", "[[host.known_process]]"] + [
        f"{k} = {toml_literal(v)}" for k, v in zip(keys, fields)
    ]
    lines[end:end] = table
    return f"{host}: known process added"


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, command, host, rest = args[0], args[1], args[2], args[3:]
    with open(path) as f:
        lines = f.read().split("\n")
    if command == "ipban" and len(rest) == 1:
        done = set_ipban(lines, host, rest[0])
    elif command == "known-process" and len(rest) == 4:
        done = add_known_process(lines, host, rest)
    else:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    if done is None:
        print(f"no [[host]] named {host}", file=sys.stderr)
        return 1
    mode = os.stat(path).st_mode
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode & 0o777)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp, path)
    print(done)
    return 0


if __name__ == "__main__":
    sys.exit(main())
