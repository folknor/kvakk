#!/usr/bin/env python3
"""Set a host's staff list in config.toml without printing the file.

Usage: set-staff.py CONFIG HOST [DOMAIN\\name ...]

With no accounts, removes the staff list.
Rewrites CONFIG in place (mode kept). Requires Python 3.11+, tomlkit and
kvakk on PATH to validate the result.
"""

import sys

from edit_host import edit


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, host, *accounts = sys.argv[1:]
    return edit(path, host, "staff", accounts, f"{host}: staff set to {len(accounts)} account(s)")


if __name__ == "__main__":
    sys.exit(main())
