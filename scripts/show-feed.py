#!/usr/bin/env python3
"""Print kvakk's retained ntfy messages since a Unix time, as the phone gets them.

Usage: show-feed.py URL TOKEN_FILE SINCE_UNIX

Polls URL/alerts/json?poll=1&since=SINCE with Basic auth (any user, the
token file's contents as password) and prints each message's time, priority,
tags, title and text. Read-only.
"""

import base64
import json
import sys
import urllib.request


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    url, token_file, since = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    token = open(token_file).read().strip()
    auth = base64.b64encode(f"x:{token}".encode()).decode()
    req = urllib.request.Request(
        f"{url}/alerts/json?poll=1&since={since}",
        headers={"Authorization": f"Basic {auth}"},
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        for line in r.read().decode().splitlines():
            m = json.loads(line)
            if m.get("event") != "message":
                continue
            print(f"--- {m.get('time')} p{m.get('priority')} {m.get('tags')} {m.get('title')}")
            print(m.get("message"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
