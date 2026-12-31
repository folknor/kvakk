#!/usr/bin/env python3
"""Add per-host site rules to config.toml without printing the file.

Usage:
  set-site-rules.py CONFIG ipban HOST PATH
  set-site-rules.py CONFIG known-process HOST PARENT_NAME USER IMAGE COMMAND_LINE

Sets ipban or appends a known process unless all four fields match an entry
(parent name ignores ASCII case).
Refuses to append to known processes not written as [[host.known_process]].
Rewrites CONFIG in place (mode kept). Requires Python 3.11+ and
kvakk on PATH to validate the result.
"""

import sys

from edit_host import edit


def main() -> int:
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, command, host, *rest = args
    if command == "ipban" and len(rest) == 1:
        return edit(path, host, "ipban", rest[0], f"{host}: ipban set")
    if command == "known-process" and len(rest) == 4:
        rule = dict(zip(("parent_name", "user", "image", "command_line"), rest))
        return edit(path, host, "known_process", rule, f"{host}: known process added")
    print(__doc__.strip(), file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
