#!/usr/bin/env python3
"""List the post envelopes in a kvakk store from a byte offset on.

Usage: store-posts.py STORE [FROM_OFFSET]

Scans the store's bytes for JSON objects that carry "host" and "sent" (a
post body as the sender wrote it) and prints each one's offset, host, id,
sent, and whether it is a heartbeat or an events post with how many
events. Read-only; prints nothing else of the body.
"""

import sys
from pathlib import Path

from store_posts import envelopes


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    start = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    found = 0
    for offset, obj in envelopes(Path(sys.argv[1]).read_bytes(), start):
        found += 1
        kind = f"events {len(obj['events'])}" if isinstance(obj.get("events"), list) else "heartbeat"
        print(f"{offset}: host {obj.get('host')!r} id {obj.get('id')!r} sent {obj.get('sent')!r} {kind}")
    if not found:
        print("no post envelopes from that offset")
    return 0


if __name__ == "__main__":
    sys.exit(main())
