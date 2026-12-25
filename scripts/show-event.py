#!/usr/bin/env python3
"""Print selected fields of stored events with a given Windows record number.

Usage: show-event.py STORE RECORD [FIELD ...]

Scans the store's bytes for post envelopes with events matching RECORD and
prints their channel, provider, id and the named fields (default: the 4624
logon fields kvakk judges), each value with its repr so stray bytes show.
Read-only; prints nothing else of the body.
"""

import sys
from pathlib import Path

from store_posts import envelopes

DEFAULT = ["LogonType", "TargetUserSid", "TargetUserName", "TargetDomainName"]


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, record = sys.argv[1], sys.argv[2]
    names = sys.argv[3:] or DEFAULT
    wanted = int(record)
    found = 0
    for _, post in envelopes(Path(path).read_bytes()):
        events = post.get("events")
        if not isinstance(events, list):
            continue
        for event in events:
            if not isinstance(event, dict):
                continue
            number = event.get("record")
            if type(number) is not int or number != wanted:
                continue
            found += 1
            print(f"event {found}: {event.get('channel')!r} {event.get('provider')!r} id {event.get('id')!r}")
            fields = event.get("fields")
            if isinstance(fields, list):
                for pair in fields:
                    if isinstance(pair, list) and len(pair) == 2 and pair[0] in names:
                        print(f"  {pair[0]} = {pair[1]!r}")
    if not found:
        print("no event with that record")
    return 0


if __name__ == "__main__":
    sys.exit(main())
