#!/usr/bin/env python3
"""Generate stores of simulated traffic and measure the receiver's cold start on them.

Usage:
  store-bench.py generate CASE HOSTS DAYS BATCHES EVENTS MESSAGE
  store-bench.py measure CASE [RUNS]

generate runs the generate_store test (src/ledger/generate.rs) in release
with KVAKK_GENERATE set, again until its progress file says done (each run
stays inside brokkr's per-test cap), which writes research/stores/CASE/: a config.toml
for HOSTS hosts and a store of DAYS days ending now, BATCHES event posts per
host per day of on average EVENTS events each, with rendered messages when
MESSAGE is 1 (0 omits bookkeeping messages). Only an unfinished case with
the same parameters and generator version can resume.

measure builds the release receiver and starts it RUNS times (default 3)
in research/stores/CASE with HOME there too, alternating a cold page cache
for the store (POSIX_FADV_DONTNEED, which drops its clean pages) and a warm
one. Each run reports the milliseconds from spawn to the "records replayed"
line and to the "listening" line, VmHWM at listening, the whole run's peak
RSS from wait4 after SIGTERM, and whether the store's length changed. A run
not listening within 30 seconds, deploy's readiness deadline, is reported
as a miss and stopped.
"""

import json
import os
import re
import selectors
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STORES = ROOT / "research" / "stores"
DEADLINE = 30.0


def generate(args: list[str]) -> int:
    if len(args) != 6:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    env = dict(os.environ, KVAKK_GENERATE=" ".join(args))
    command = ["brokkr", "test", "generate_store", "--release", "--timeout", "280"]
    progress = STORES / args[0] / "progress"
    began = time.monotonic()
    # Each run generates whole days for a bounded time and records where it
    # stopped, inside brokkr's per-test cap; the last reaches the wall clock.
    # Always let Rust validate an existing case, including a completed one.
    while True:
        code = subprocess.run(command, cwd=ROOT, env=env, check=False).returncode
        if code != 0:
            return code
        if json.loads(progress.read_bytes())["done"]:
            break
    print(f"{args[0]}: generated in {time.monotonic() - began:.0f} s")
    return 0


def build() -> str:
    out = subprocess.run(
        ["brokkr", "build", "--release"], cwd=ROOT, capture_output=True, text=True, check=True
    )
    return out.stdout.strip().splitlines()[-1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def drop_cache(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    finally:
        os.close(fd)


def vm_hwm(pid: int) -> int | None:
    try:
        text = Path(f"/proc/{pid}/status").read_text()
    except OSError:
        return None
    m = re.search(r"^VmHWM:\s+(\d+) kB", text, re.M)
    return int(m.group(1)) if m else None


def run_once(binary: str, case: Path, cold: bool) -> dict:
    store = case / "data" / "store"
    before = store.stat().st_size
    if cold:
        drop_cache(store)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(case), "PORT": str(free_port())}
    start = time.monotonic()
    proc = subprocess.Popen(
        [binary], cwd=case, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    sel = selectors.DefaultSelector()
    sel.register(proc.stderr, selectors.EVENT_READ)
    replayed = listening = hwm = None
    records = None
    buffer = tail = b""
    while listening is None:
        left = DEADLINE - (time.monotonic() - start)
        if left <= 0:
            break
        if not sel.select(timeout=left):
            continue
        chunk = os.read(proc.stderr.fileno(), 65536)
        if not chunk:
            break
        tail = (tail + chunk)[-4096:]
        buffer += chunk
        while b"\n" in buffer:
            line, buffer = buffer.split(b"\n", 1)
            text = line.decode("utf-8", "replace")
            now = time.monotonic() - start
            m = re.search(r"(\d+) records replayed", text)
            if m and replayed is None:
                replayed, records = now, int(m.group(1))
            if "listening on" in text and listening is None:
                listening = now
                hwm = vm_hwm(proc.pid)
    sel.close()
    # EOF tells us about early exit. Popen.poll and even send_signal can
    # reap the child, losing wait4's usage. Its PID stays ours until wait4.
    try:
        os.kill(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    stopped = time.monotonic()
    # Drain while stopping, keeping diagnostics from both sides of SIGTERM.
    while chunk := os.read(proc.stderr.fileno(), 65536):
        tail = (tail + chunk)[-4096:]
    proc.stderr.close()
    _, status, usage = os.wait4(proc.pid, 0)
    proc.returncode = os.waitstatus_to_exitcode(status)
    if proc.returncode != 0:
        print(tail.decode("utf-8", "replace"), file=sys.stderr, end="")
    return {
        "cache": "cold" if cold else "warm",
        "records": records,
        "replayed_ms": None if replayed is None else round(replayed * 1000),
        "listening_ms": None if listening is None else round(listening * 1000),
        "miss": listening is None,
        "hwm_kib": hwm,
        "peak_kib": usage.ru_maxrss,
        "exit": proc.returncode,
        "stop_ms": round((time.monotonic() - stopped) * 1000),
        "store_bytes": before,
        "grew": store.stat().st_size - before,
    }


def measure(args: list[str]) -> int:
    if len(args) not in (1, 2):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    case = STORES / args[0]
    runs = int(args[1]) if len(args) == 2 else 3
    binary = build()
    for i in range(runs):
        result = run_once(binary, case, cold=i % 2 == 0)
        print(args[0], " ".join(f"{k}={v}" for k, v in result.items()), flush=True)
    return 0


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] not in ("generate", "measure"):
        print(__doc__.strip(), file=sys.stderr)
        return 2
    return (generate if sys.argv[1] == "generate" else measure)(sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
