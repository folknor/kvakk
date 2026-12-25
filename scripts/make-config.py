#!/usr/bin/env python3
"""Issue fresh tokens and write config.toml plus one private file per token.

Writes ./config.toml and ./.secrets/<name>.token (mode 600, directory 700)
from the project root. Refuses to overwrite either, so existing tokens are
never replaced by accident. Prints names and paths only, never a token.
"""

import os
import secrets
import sys
from pathlib import Path

from host_config import host_key

# Replace these example entries with the receiver's sender roster.
HOSTS = [
    ("server-01", {}),
    ("server-02", {"tamper": "false"}),
    ("watcher-01", {"defender": "false"}),
]


def write_private(path: Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    config = root / "config.toml"
    secret_dir = root / ".secrets"
    if config.exists():
        print(f"refusing: {config} exists", file=sys.stderr)
        return 1
    if secret_dir.exists() and any(secret_dir.iterdir()):
        print(f"refusing: {secret_dir} is not empty", file=sys.stderr)
        return 1
    names = [name for name, _ in HOSTS] + ["ntfy"]
    try:
        keys = {host_key(name) for name in names}
    except ValueError:
        print("refusing: invalid host name", file=sys.stderr)
        return 1
    if len(keys) != len(names):
        print("refusing: duplicate host or reserved ntfy name", file=sys.stderr)
        return 1
    tokens = {name: secrets.token_hex(32) for name in names}
    if len(set(tokens.values())) != len(tokens):
        print("refusing: duplicate token drawn", file=sys.stderr)
        return 1

    lines = []
    for name, extra in HOSTS:
        lines += ["[[host]]", f'name = "{name}"', f'token = "{tokens[name]}"']
        lines += [f"{k} = {v}" for k, v in extra.items()]
        lines.append("")
    lines += ["[ntfy]", f'token = "{tokens["ntfy"]}"', "", "[logins]", "exclude = []", ""]
    os.umask(0o077)
    secret_dir.mkdir(mode=0o700, exist_ok=True)
    write_private(config, "\n".join(lines))

    for name in names:
        write_private(secret_dir / f"{name}.token", tokens[name] + "\n")

    print(f"wrote {config}")
    for name in names:
        print(f"wrote {secret_dir / (name + '.token')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
