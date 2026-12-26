"""Edit one receiver host. Requires Python 3.11+, tomlkit and kvakk on PATH."""

import fcntl
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from host_config import host_key

try:
    import tomlkit
except ModuleNotFoundError:
    sys.exit("host edits require tomlkit (python3 -m pip install tomlkit)")


def render(source: str, name: str, field: str, value) -> str:
    # Compute the expected config independently of the formatting-preserving
    # edit. In particular, a subtable must still belong to the same host.
    expected = tomllib.loads(source)
    hosts = expected["host"]
    keys = [host_key(host["name"]) for host in hosts]
    key = host_key(name)
    if keys.count(key) != 1:
        raise ValueError("expected one matching host")
    index = keys.index(key)
    host = hosts[index]
    if field == "name" and host_key(value) in keys:
        raise ValueError("host name already configured")
    if field == "known_process":
        rules = host.get(field, [])
        if any(rule["command_line"] == value["command_line"] for rule in rules):
            return source
        value = [*rules, value]

    doc = tomlkit.parse(source)
    target = doc["host"][index]
    if field == "staff" and not value:
        host.pop(field, None)
        target.pop(field, None)
    else:
        host[field] = value
        if field == "known_process" and field in target:
            target[field].append(value[-1])
        else:
            target[field] = value
    result = tomlkit.dumps(doc)
    if tomllib.loads(result) != expected:
        raise ValueError("unexpected configuration change")
    return result


class Refused(Exception):
    pass


def check_names(kvakk: str, candidate: Path, directory: Path) -> None:
    """Ask the store, where it is beside the config, whether the names and pins fit."""
    try:
        # The entry itself: a link to nowhere is a store that cannot be read.
        os.lstat(directory / "data")
    except FileNotFoundError:
        print(
            f"warning: no data directory in {directory}, so the new name was not checked"
            " against the receiver's store; run kvakk --check there before the restart",
            file=sys.stderr,
        )
        return
    # The candidate has loaded, and neither output quotes a config.
    checked = subprocess.run(
        [kvakk, "--check", candidate], cwd=directory,
        capture_output=True, encoding="utf-8", errors="replace",
    )
    if checked.returncode != 0:
        raise Refused(checked.stderr.strip())
    print(checked.stdout.strip(), flush=True)


def replace(path: Path, result: str, mode: int, renamed: bool) -> None:
    # Isolate --status from the live data directory. The candidate stays
    # on the same filesystem for atomic replacement.
    with tempfile.TemporaryDirectory(dir=path.parent) as directory:
        root = Path(directory)
        (root / "data").mkdir()
        candidate = root / "config.toml"
        candidate.write_bytes(result.encode())
        # One binary for both, wherever each runs: PATH may have relative entries.
        found = shutil.which("kvakk")
        if found is None:
            raise FileNotFoundError("kvakk is not on PATH")
        kvakk = os.path.abspath(found)
        subprocess.run(
            [kvakk, "--status"], cwd=root, check=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if renamed:
            check_names(kvakk, candidate, path.parent)
        candidate.chmod(mode)
        os.replace(candidate, path)


def edit(filename: str, name: str, field: str, value, message: str) -> int:
    try:
        path = Path(filename).resolve(strict=True)
        # A lock on the file itself would follow the old inode across rename.
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX)
            with path.open("r", encoding="utf-8", newline="") as current:
                mode = stat.S_IMODE(os.fstat(current.fileno()).st_mode)
                source = current.read()
            result = render(source, name, field, value)
            if result != source:
                replace(path, result, mode, field == "name")
            elif field == "known_process":
                message = f"{name}: known process already present, nothing changed"
        finally:
            os.close(directory)
    except subprocess.CalledProcessError:
        print("refusing: kvakk rejected the edited config", file=sys.stderr)
        return 1
    except Refused as error:
        print(f"refusing: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"cannot edit config: {error}", file=sys.stderr)
        return 1
    except (ValueError, TypeError, KeyError, AttributeError, tomlkit.exceptions.TOMLKitError):
        # Parser errors can quote the source, including tokens.
        print("refusing: invalid config, missing or conflicting host, or unsafe edit", file=sys.stderr)
        return 1
    print(message)
    return 0
