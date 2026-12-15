#!/usr/bin/env python3
"""Print selected fields of stored events with a given Windows record number.

Usage: show-event.py STORE RECORD [FIELD ...]

Scans the store's bytes for JSON event objects carrying "record":RECORD and
prints their channel, provider, id and the named fields (default: the 4624
logon fields kvakk judges), each value with its repr so stray bytes show.
Read-only; prints nothing else of the body.
"""

import json
import re
import sys

DEFAULT = ["LogonType", "TargetUserSid", "TargetUserName", "TargetDomainName"]


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, record = sys.argv[1], sys.argv[2]
    names = sys.argv[3:] or DEFAULT
    data = open(path, "rb").read()
    decoder = json.JSONDecoder()
    found = 0
    needle = re.compile(rb'"record"\s*:\s*' + re.escape(record.encode()) + rb"\b")
    for m in needle.finditer(data):
        start = data.rfind(b'{"channel"', 0, m.start())
        if start < 0:
            continue
        try:
            event, _ = decoder.raw_decode(data[start:].decode("utf-8", "replace"))
        except ValueError:
            continue
        found += 1
        print(f"event {found}: {event.get('channel')!r} {event.get('provider')!r} id {event.get('id')}")
        for name, value in event.get("fields", []):
            if name in names:
                print(f"  {name} = {value!r}")
    if not found:
        print("no event with that record")
    return 0


if __name__ == "__main__":
    sys.exit(main())
