"""Edit one receiver host. Requires Python 3.11+ and kvakk on PATH."""

import fcntl
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

from host_config import host_key, toml_string


class Refused(Exception):
    """An edit that is not made, with a reason that quotes no config."""


def parse(text: str) -> dict | None:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None


def statements(source: str) -> list[tuple[str, dict]]:
    """Each header, key with its value, comment line and blank line, with what it parses to.

    tomllib alone reads TOML here. A line break that leaves a string or an array
    open leaves text that does not parse, so a statement is the shortest run of
    lines that does.
    """
    result = []
    text = ""
    # No splitlines(): it also breaks at characters TOML allows in a string.
    for line in re.findall(r"[^\n]*\n|[^\n]+", source):
        text += line
        content = parse(text)
        if content is not None:
            result.append((text, content))
            text = ""
    if text:
        raise ValueError("unfinished statement")
    return result


def header(text: str, content: dict | None) -> list[str] | None:
    """The path of the table a statement opens, None if it opens none."""
    if not content or not text.lstrip().startswith("["):
        return None
    path = []
    while content:
        if isinstance(content, list):
            content = content[-1]
        else:
            key, content = next(iter(content.items()))
            path.append(key)
    return path


def with_value(text: str, value: str) -> str:
    """The statement with its key as spelled, a new value and its trailing comment."""
    # Neither "=" in a quoted key nor "#" in a string or an array ends a
    # text that parses.
    start = next(
        i + 1 for i, c in enumerate(text) if c == "=" and parse(text[:i] + "=0") is not None
    )
    end = next(
        (i for i, c in enumerate(text) if c == "#" and parse(text[:i]) is not None), len(text)
    )
    old = text[start:end]
    lead = old[:len(old) - len(old.lstrip())]
    trail = old[len(old.rstrip()):]
    return text[:start] + lead + value + trail + text[end:]


def table_end(texts: list[str], last: int, stop: int) -> int:
    """Where a new table goes between the last statement of one and the next header.

    Comments there can hold settings. Behind a key that is commented out and
    before a header that is, both still belong where they did if the comment
    signs are taken away. A convention only: what looks like a header can be a
    line of a string that is commented out.
    """
    at = stop
    for i in range(last + 1, stop):
        disabled = texts[i].strip().lstrip("#").strip()
        if header(disabled, parse(disabled)):
            at = i
            break
    # Without a key among them, comment lines right above a header are its
    # heading if a blank line sets them off.
    if at < len(texts) and not any("=" in text for text in texts[last + 1:at]):
        heading = at
        while heading > last + 1 and texts[heading - 1].strip():
            heading -= 1
        if heading > last + 1:
            at = heading
    while at > last + 1 and not texts[at - 1].strip():
        at -= 1
    return at


def edit_text(source: str, count: int, index: int, field: str, value) -> str:
    """Splice the change into the text of the host at index of count."""
    parts = statements(source)
    texts = [text for text, _ in parts]
    paths = [header(*part) for part in parts]
    headers = [i for i, path in enumerate(paths) if path is not None]
    hosts = [i for i in headers if paths[i] == ["host"]]
    if len(hosts) != count:
        raise Refused("hosts not written as [[host]] tables can only be edited by hand")
    start = hosts[index]
    newline = "\r\n" if texts[start].endswith("\r\n") else "\n"

    def table_stop(at: int) -> int:
        return next((i for i in headers if i > at), len(parts))

    keys = {key: i for i in range(start + 1, table_stop(start)) for key in parts[i][1]}
    if field == "known_process":
        if field in keys:
            raise Refused(
                "known processes not written as [[host.known_process]] tables"
                " can only be edited by hand"
            )
        # A host's tables may stand behind others, up to the next host.
        limit = next((i for i in hosts if i > start), len(parts))
        tables = [i for i in headers if start <= i < limit and paths[i][0] == "host"]
        table = ([i for i in tables if paths[i] == ["host", field]] or tables)[-1]
        stop = table_stop(table)
        last = max(i for i in range(table, stop) if parts[i][1])
        at = table_end(texts, last, stop)
        lines = ["", "[[host.known_process]]"]
        lines += [f"{key} = {toml_string(text)}" for key, text in value.items()]
    else:
        written = (
            f"[{', '.join(map(toml_string, value))}]" if isinstance(value, list)
            else toml_string(value)
        )
        if field in keys:
            at = keys[field]
            changed = with_value(texts[at], written) if value != [] else ""
            return "".join([*texts[:at], changed, *texts[at + 1:]])
        # Before the subtables, or it would be a key of one.
        at = keys["name"] + 1
        lines = [f"{field} = {written}"]
    before = "".join(texts[:at])
    if not before.endswith("\n"):
        before += newline
    return before + "".join(line + newline for line in lines) + "".join(texts[at:])


def render(source: str, name: str, field: str, value) -> str:
    # Compute the expected config independently of the edit of the text. In
    # particular, a subtable must still belong to the same host.
    expected = tomllib.loads(source)
    hosts = expected["host"]
    if not isinstance(hosts, list):
        raise ValueError("host is no array")
    keys = [host_key(host["name"]) for host in hosts]
    key = host_key(name)
    if keys.count(key) != 1:
        raise ValueError("expected one matching host")
    index = keys.index(key)
    host = hosts[index]
    if field == "name" and host_key(value) in keys and value.lower() != key:
        raise ValueError("host name already configured")
    if field == "known_process":
        rules = host.setdefault(field, [])
        if not isinstance(rules, list):
            raise ValueError("known_process is no array")
        for rule in rules:
            parent = rule["parent_name"]
            if parent == value["parent_name"] or (
                parent.isascii() and parent.lower() == value["parent_name"].lower()
                and value["parent_name"].isascii()
            ):
                if all(rule[k] == value[k] for k in ("user", "image", "command_line")):
                    return source
        rules.append(value)
    elif value == []:
        if field not in host:
            return source
        del host[field]
    elif host.get(field) == value:
        return source
    else:
        host[field] = value

    result = edit_text(source, len(hosts), index, field, value)
    if tomllib.loads(result) != expected:
        raise ValueError("unexpected configuration change")
    return result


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
    except (ValueError, TypeError, KeyError, AttributeError):
        # Parser errors can quote the source, including tokens.
        print("refusing: invalid config, missing or conflicting host, or unsafe edit", file=sys.stderr)
        return 1
    print(message)
    return 0
