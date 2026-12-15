#!/usr/bin/env python3
"""Rename a [[host]] in config.toml, keeping its token and settings.

Usage: rename-host.py CONFIG OLD NEW

Rewrites the one `name = "OLD"` line to `name = "NEW"` in place (mode kept).
Refuses if OLD is not there exactly once or NEW already is. Prints only
what it changed, never a token.
"""

import os
import sys


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, old, new = sys.argv[1:]
    with open(path) as f:
        lines = f.read().split("\n")
    old_line, new_line = f'name = "{old}"', f'name = "{new}"'
    if lines.count(old_line) != 1:
        print(f"refusing: {old} is not configured exactly once", file=sys.stderr)
        return 1
    if new_line in lines:
        print(f"refusing: {new} is already configured", file=sys.stderr)
        return 1
    lines[lines.index(old_line)] = new_line
    mode = os.stat(path).st_mode
    tmp = path + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode & 0o777)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(lines))
    os.replace(tmp, path)
    print(f"renamed {old} to {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
