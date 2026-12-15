#!/usr/bin/env python3
"""Set a host's staff list in config.toml without printing the file.

Usage: set-staff.py CONFIG HOST [DOMAIN\\name ...]

Rewrites CONFIG in place (mode kept), replacing any `staff = [...]` line in
HOST's [[host]] block, or adding one after its `name` line. With no
accounts, removes the line. Prints only what it changed, never a token.
"""

import os
import sys


def toml_string(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, host, accounts = sys.argv[1], sys.argv[2], sys.argv[3:]
    with open(path) as f:
        lines = f.read().split("\n")
    name_line = f'name = "{host}"'
    try:
        at = lines.index(name_line)
    except ValueError:
        print(f"no [[host]] named {host}", file=sys.stderr)
        return 1
    # The block ends at the next table header or end of file.
    end = next(
        (i for i in range(at + 1, len(lines)) if lines[i].startswith("[")), len(lines)
    )
    lines = [l for i, l in enumerate(lines) if not (at < i < end and l.startswith("staff ="))]
    if accounts:
        lines.insert(at + 1, "staff = [" + ", ".join(toml_string(a) for a in accounts) + "]")
    mode = os.stat(path).st_mode
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode & 0o777)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp, path)
    print(f"{host}: staff set to {len(accounts)} account(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
