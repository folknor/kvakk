#!/usr/bin/env python3
"""Rename a [[host]] in config.toml, keeping its token and settings.

Usage: rename-host.py CONFIG OLD NEW

Refuses an absent or ambiguous host or an existing destination name, and,
where the receiver's data directory is beside CONFIG, an unpinned host
taking a tailnet node's name. A pin taking another node's name warns and
proceeds. Without the data directory it says the name was not checked.
Rewrites CONFIG in place (mode kept). Requires Python 3.11+, tomlkit and
kvakk on PATH to validate the result.
"""

import sys

from edit_host import edit


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, old, new = sys.argv[1:]
    return edit(path, old, "name", new, f"renamed {old} to {new}")


if __name__ == "__main__":
    sys.exit(main())
