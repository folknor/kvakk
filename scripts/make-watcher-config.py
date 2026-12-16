#!/usr/bin/env python3
"""Build the watcher config and user unit into .secrets/.

Usage: make-watcher-config.py <receiver URL ending in /v1/> <watcher host> <gmail address> <owner address>

Reads .secrets/<watcher host>.token (from make-config.py) and
.secrets/gmail-app-password (the owner's, by hand). Writes
.secrets/watcher-config.toml (600) and .secrets/kvakk.service, per
"Running the watcher" in src/watcher.rs. Refuses to overwrite. Prints
paths only, never a secret.
"""

import os
import sys
from pathlib import Path

UNIT = """[Unit]
Description=kvakk watcher

[Service]
Type=notify
ExecStart=%h/.cargo/bin/kvakk --watcher
Restart=on-failure
RestartSec=30
TimeoutStartSec=60
TimeoutStopSec=10

[Install]
WantedBy=default.target
"""


def toml_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def write_new(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def main() -> int:
    if len(sys.argv) != 5:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    url, host, user, to = sys.argv[1:]
    if (
        not 1 <= len(host) <= 63
        or host.startswith("-")
        or host.endswith("-")
        or not all(c.isascii() and (c.isalnum() or c == "-") for c in host)
    ):
        print("refusing: invalid watcher host name", file=sys.stderr)
        return 2
    secrets = Path(__file__).resolve().parent.parent / ".secrets"
    token = (secrets / f"{host}.token").read_text().strip()
    # Google shows app passwords as four groups of four; the spaces are display.
    password = "".join((secrets / "gmail-app-password").read_text().split())
    if not password:
        print("refusing: gmail-app-password is empty", file=sys.stderr)
        return 1

    config = "\n".join([
        "[watcher]",
        f"url = {toml_string(url)}",
        f"host = {toml_string(host)}",
        f"token = {toml_string(token)}",
        "",
        "[mail]",
        'server = "smtp.gmail.com"',
        f"user = {toml_string(user)}",
        f"password = {toml_string(password)}",
        f"to = {toml_string(to)}",
        "",
    ])
    os.umask(0o077)
    write_new(secrets / "watcher-config.toml", config)
    write_new(secrets / "kvakk.service", UNIT)
    print(f"wrote {secrets / 'watcher-config.toml'}")
    print(f"wrote {secrets / 'kvakk.service'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
