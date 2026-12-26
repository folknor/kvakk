#!/usr/bin/env python3
"""kvakk's reference Linux reporter: a ZED hook, a smartd hook and the heartbeat.

It posts to kvakk under reference/protocol.md: ZFS events and SMART failures
to `POST linux`, and every five minutes a heartbeat with the host's pools and
watched filesystems to `POST heartbeat`. Python 3.11 or later, standard
library only. Run as root (zed and smartd run their hooks as root).

  kvakk_linux.py zed        run by zed through zed.d/all-kvakk.sh
  kvakk_linux.py smartd     run by smartd through kvakk-smartd
  kvakk_linux.py heartbeat  run every 5 minutes by a timer

The config is TOML, at $KVAKK_LINUX_CONFIG or /etc/kvakk/linux.toml, mode
0600, owned by root:

  url = "https://kvakk.example.org"    # the receiver; https, or http to loopback
  host = "server-01"                   # this host's configured kvakk name
  token = "..."                        # this host's token
  state = "/var/lib/kvakk-linux"       # the default: queue/, rejected/, locks
  filesystems = ["/", "/srv"]          # mount points whose fill is reported
  zpool = ["zpool"]                    # the zpool command to run; see below

A reading that cannot be taken is reported and pages. So list only mount
points that are always mounted, and set zpool on a host whose pools must be
watched: every failure is then reported, a missing command included. Without
the key the reporter runs "zpool" and takes a host with neither that command
nor the zfs module loaded for one without ZFS. zpool = [] watches no pools,
for a host that has the tool and no use for it. A zpool command that is a
wrapper must write nothing of its own to stdout, fail where a write is
refused (output is limited to OUTPUT_MAX), and end by exec of zpool with
inherited file descriptors left open, or a hung listing can be started again
by every run.

For the tailnet listener, set tailnet = true and use an http receiver base
URL (without /v1/). The reporter connects directly and sends no token. Set
host for a pinned name, or omit it to derive the first label of Self.DNSName
from tailscale status --json. The state directory keeps the candidate in
tailnet-host.json until a 403 allows another lookup. A stored answer
confirms the name from that post and ends lookups.

Delivery. A hook writes its one post durably into queue/ before it sends
anything, so a fault survives a receiver outage, a crash or a reboot. The
post is then tried once at once, by whichever hook or heartbeat run holds the
send lock, before older queued posts are retried oldest first; a hook that
cannot take the lock leaves its post to the holder, which looks again before
it exits, and the next heartbeat run sends whatever is left. A hook spends at
most HOOK_BUDGET seconds sending, so zed and smartd are not held up. At most
two requests are in flight from this reporter: the fresh heartbeat and the
send lock holder's one. A separate periodic lock lets an overlapping
heartbeat invocation exit successfully without sending. As "The answers"
says, only kvakk's own 200 removes a post. Its own 400 or 413 moves it to
rejected/ (or splits it) and anything else leaves it queued.

Until an automatic name is confirmed, the heartbeat goes into the queue
before sending. Otherwise it goes there only if unacknowledged. After a
403, retries under that name wait for the next run.

Storage. zpool, and each mount point's measurement (this script again, as
"measure MOUNT"), runs as a process of its own, all at once and for at most
READ_TIMEOUT seconds, since a hung pool or mount can block one beyond any
kill. The heartbeat then says so and goes out all the same. Such a process
keeps the lock it inherited (probes/), and later runs start no second one
beside it. The Python interpreter, this script, the zpool command, every
directory of PATH and the state directory must not be on storage that can
hang.

What a host needs, besides the config:
  zed.d:   zed.d/all-kvakk.sh linked into zed's zedlet directory.
  smartd:  DEVICESCAN ... -m <nomailer> -M exec /path/to/kvakk-smartd
  timer:   kvakk-linux-heartbeat.service and .timer, every 5 minutes.
"""

import contextlib
import datetime
import errno
import fcntl
import hashlib
import http.client
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import threading
import time
import tomllib
import urllib.parse
import uuid

NAME = "kvakk-linux"
VERSION = "1.3.0"
SENDER = f"{NAME} {VERSION}"

CONFIG = "/etc/kvakk/linux.toml"
STATE = "/var/lib/kvakk-linux"

POST_MAX = 512 * 1024  # the contract's client-side size, under kvakk's 1 MiB
ANSWER_MAX = 64 * 1024
REQUEST_MAX = 10.0  # seconds for one request, the whole of it
HOOK_BUDGET = 20.0
RUN_BUDGET = 120.0
LOCK_WAIT = 60.0
READ_TIMEOUT = 30.0  # seconds for all storage readings together
READ_RETRY = 15.0  # seconds before what failed is read once more
REAP_WAIT = 2.0
OUTPUT_MAX = 1024 * 1024  # bytes
TAILSCALE_TIMEOUT = 5.0
STALE_TEMP = 3600.0
RESOURCES_MAX = 100
# Encoded bytes for the pools, and for the configured mount points. With 100
# errors of at most 1,200 bytes each beside the mounts, a heartbeat always
# fits in POST_MAX.
RESOURCES_BYTES = 128 * 1024
ERROR_MAX = 200  # characters
ZFS_MODULE = "/sys/module/zfs"

# The ZED classes kvakk recognises (protocol.md "POST linux"); kvakk alerts
# on any other at critical as unrecognised, so they are never sent.
ZED_CLASSES = (
    "resource.fs.zfs.statechange",
    "sysevent.fs.zfs.scrub_finish",
    "sysevent.fs.zfs.resilver_finish",
)
ZED_PREFIX = "ereport.fs.zfs."

DONE, SPLIT, REJECT, KEEP = "done", "split", "reject", "keep"


class ConfigError(Exception):
    pass


def warn(text):
    print(f"{NAME}: {text}", file=sys.stderr)


# ---------------------------------------------------------------- config


# Numeric only: a name such as localhost is resolved later, and a resolver
# could send it elsewhere with the token in clear.
LOOPBACK = ("127.0.0.1", "::1")


def host_name(name):
    return isinstance(name, str) and re.fullmatch(
        r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", name
    ) is not None


class Config:
    def __init__(self, raw):
        self.url = raw.get("url")
        self.host = raw.get("host")
        self.tailnet = raw.get("tailnet", False)
        if not isinstance(self.tailnet, bool):
            raise ConfigError("tailnet must be true or false")
        self.auto_name = self.tailnet and "host" not in raw
        self.token = None if self.tailnet else raw.get("token")
        self.state = raw.get("state", STATE)
        self.filesystems = raw.get("filesystems", [])
        self.zpool = raw.get("zpool", ["zpool"])
        self.pools_expected = "zpool" in raw
        for key, value in (("url", self.url), ("state", self.state)):
            if not isinstance(value, str) or not value:
                raise ConfigError(f"{key} must be a non-empty string")
        if not self.auto_name and not host_name(self.host):
            raise ConfigError("host must be a kvakk host name")
        if not self.tailnet and (not isinstance(self.token, str) or not self.token):
            raise ConfigError("token must be a non-empty string")
        u = urllib.parse.urlsplit(self.url)
        if not u.hostname or u.username is not None or u.password is not None:
            raise ConfigError("url must have a receiver address without credentials")
        if self.tailnet:
            if u.scheme != "http":
                raise ConfigError("with tailnet, url must be http")
            self.https = False
        elif u.scheme == "https":
            self.https = True
        elif u.scheme == "http" and u.hostname in LOOPBACK:
            # Plain HTTP would carry the token in clear; only to this machine.
            self.https = False
        else:
            raise ConfigError("url must be https, or http to a loopback address")
        if u.path not in ("", "/") or u.query or u.fragment:
            raise ConfigError("url is the receiver's base, without a path")
        self.address = u.hostname
        self.port = u.port or (443 if self.https else 80)
        if (not isinstance(self.filesystems, list)
                or not all(isinstance(m, str) and m for m in self.filesystems)):
            raise ConfigError("filesystems must be a list of mount points")
        if len(set(self.filesystems)) != len(self.filesystems):
            raise ConfigError("filesystems names a mount point twice")
        if len(self.filesystems) > RESOURCES_MAX:
            raise ConfigError(f"filesystems lists more than {RESOURCES_MAX}")
        if sum(len(encode({"mount": m})) for m in self.filesystems) > RESOURCES_BYTES:
            raise ConfigError("filesystems is too long to send")
        if (not isinstance(self.zpool, list)
                or not all(isinstance(a, str) and a for a in self.zpool)):
            raise ConfigError("zpool must be a list of non-empty strings")


def load_config(path=None):
    path = path or os.environ.get("KVAKK_LINUX_CONFIG") or CONFIG
    with open(path, "rb") as f:
        return Config(tomllib.load(f))


# ---------------------------------------------------------------- wire


def timestamp(ns=None):
    """RFC 3339 in UTC with nine fractional digits and a Z."""
    if ns is None:
        ns = time.time_ns()
    secs, frac = divmod(ns, 1_000_000_000)
    t = datetime.datetime.fromtimestamp(secs, datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + f".{frac:09d}Z"


def envelope(cfg, **content):
    body = {"id": str(uuid.uuid4()), "host": cfg.host, "sent": timestamp(), "sender": SENDER}
    body.update(content)
    return body


def encode(body):
    return json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode()


def _unique(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise ValueError(f"member {key!r} twice")
        seen.add(key)
    return dict(pairs)


def _no_constant(name):
    raise ValueError(f"{name} is not JSON")


def strict_json(data):
    """The answer as JSON, refusing a member named twice at any depth."""
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=_no_constant)


def _kvakk_refusal(answer):
    return (isinstance(answer, dict) and answer.get("ok") is False
            and isinstance(answer.get("refused"), str))


def _kvakk_stored(answer, post_id, endpoint):
    if not (isinstance(answer, dict) and answer.get("ok") is True and answer.get("id") == post_id):
        return False
    if endpoint != "heartbeat":
        return True
    mail = answer.get("mail_open")
    return (answer.get("health") in ("ok", "degraded") and isinstance(mail, list)
            and all(m in ("check-failed", "send-failed") for m in mail)
            and len(set(mail)) == len(mail))


def classify(endpoint, data, status, answer_bytes):
    """What "The answers" tells a queueing client to do with this answer.
    Only kvakk's own answer moves a post: a proxy's 200, 400 or 413 keeps it."""
    try:
        post = json.loads(data)
        answer = strict_json(answer_bytes) if answer_bytes is not None else None
    except ValueError:
        return KEEP
    if status == 200 and _kvakk_stored(answer, post.get("id"), endpoint):
        return DONE
    if status in (400, 413) and _kvakk_refusal(answer):
        events = post.get("events")
        if status == 413 and endpoint == "linux" and isinstance(events, list) and len(events) > 1:
            return SPLIT
        return REJECT
    return KEEP


def send(cfg, endpoint, data, limit=REQUEST_MAX):
    """(status, answer bytes), or (None, None) when there was no whole answer
    within `limit` seconds. The bound holds wherever Python runs; a name
    lookup blocked inside the C resolver ends late, when the resolver gives
    up, which is why the url should name the receiver by an address or a
    name the host resolves quickly. Redirects are never
    followed, and an answer cut short of its Content-Length is no answer."""
    if cfg.https:
        conn = http.client.HTTPSConnection(cfg.address, cfg.port, timeout=limit)
    else:
        conn = http.client.HTTPConnection(cfg.address, cfg.port, timeout=limit)
    try:
        with _deadline(limit):
            headers = {"Content-Type": "application/json"}
            if not cfg.tailnet:
                headers["Authorization"] = f"Bearer {cfg.token}"
            conn.request("POST", f"/v1/{endpoint}", body=data, headers=headers)
            r = conn.getresponse()
            answer = r.read(ANSWER_MAX + 1)
            # r.length is what Content-Length still owes; read() returns a
            # short body without complaint when the peer closes early.
            if len(answer) > ANSWER_MAX or r.length:
                return None, None
            return r.status, answer
    except (OSError, http.client.HTTPException, _Expired):
        return None, None
    finally:
        conn.close()


class _Expired(Exception):
    pass


class _deadline:
    """A hard bound on the whole request: a peer that drips bytes resets
    the socket timeout, the interval timer does not. Only the main thread
    gets signals; elsewhere the socket timeout alone bounds each read."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.armed = threading.current_thread() is threading.main_thread()

    def _fire(self, signum, frame):
        raise _Expired()

    def __enter__(self):
        if self.armed:
            self.old = signal.signal(signal.SIGALRM, self._fire)
            signal.setitimer(signal.ITIMER_REAL, self.seconds)
        return self

    def __exit__(self, *exc):
        if self.armed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.old)
        return False


# ---------------------------------------------------------------- spool


class Spool:
    """queue/ and rejected/ under the state directory, beside probes/ (see
    _start).

    A queued post is a file named <sequence>.<endpoint>.<new|tried>, holding
    the post's bytes as first written. The sequence is taken under the short
    spool lock, and the file is complete and synced before it gets its name,
    so the names' order is the order posts were written. "new" means never
    attempted. The send lock covers all retries. A periodic run holds a
    lock on its own prequeued heartbeat until its first try is settled."""

    def __init__(self, state):
        self.state = state
        self.name_path = os.path.join(state, "tailnet-host.json")
        # One spool per invocation, including the handoff after a drain.
        self.deferred = set()
        self.refresh_tried = False
        self.failed_confirmations = set()
        self.queue = os.path.join(state, "queue")
        self.rejected = os.path.join(state, "rejected")
        # The state directory's parent must exist; the reporter creates only
        # the state directory and those below it. Their entries are synced on
        # every start, not only by the process that made them, since a post
        # is durable only once the directories holding it are.
        for d in (state, self.queue, self.rejected, os.path.join(state, "probes")):
            try:
                os.mkdir(d, 0o700)
            except FileExistsError:
                pass
        for d in (os.path.dirname(os.path.abspath(state)), state):
            self._sync_dir(d)

    def _lock(self, name, flags):
        fd = os.open(os.path.join(self.state, name), os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, flags)
        except OSError:
            os.close(fd)
            raise
        return fd

    def spool_lock(self):
        return self._lock("spool.lock", fcntl.LOCK_EX)

    def periodic_lock(self):
        try:
            return self._lock("periodic.lock", fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return None

    def send_lock(self, wait):
        """The send lock's descriptor, or None if another holds it. `wait` is
        how long to keep trying."""
        deadline = time.monotonic() + wait
        while True:
            try:
                return self._lock("send.lock", fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as e:
                if e.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise
            if time.monotonic() >= deadline:
                return None
            time.sleep(0.2)

    @staticmethod
    def _sync_dir(path):
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @staticmethod
    def entries(directory):
        return sorted(n for n in os.listdir(directory) if not n.startswith("."))

    def _next_sequence(self):
        path = os.path.join(self.state, "sequence")
        try:
            with open(path) as f:
                last = int(f.read().strip() or 0)
        except (FileNotFoundError, ValueError):
            last = 0
        for name in self.entries(self.queue) + self.entries(self.rejected):
            head = name.split(".", 1)[0].rstrip("ab")
            if head.isdigit():
                last = max(last, int(head))
        n = last + 1
        self._write(path, str(n).encode())
        return n

    def _write(self, path, data):
        directory = os.path.dirname(path)
        tmp = os.path.join(directory, f".{os.path.basename(path)}.{uuid.uuid4().hex}")
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.rename(tmp, path)
        self._sync_dir(directory)

    def add(self, endpoint, data, tried=False, sequence=None):
        """Write a post into the queue durably; its file name."""
        return self._locked(lambda: self._add(endpoint, data, tried, sequence))

    def _add(self, endpoint, data, tried, sequence=None):
        seq = f"{self._next_sequence():020d}" if sequence is None else sequence
        name = f"{seq}.{endpoint}.{'tried' if tried else 'new'}"
        if sequence is not None and any(
                n.split(".", 1)[0] == seq for n in self.entries(self.queue)):
            # A split interrupted by a crash, done again: the half
            # already written keeps its id.
            return name
        self._write(os.path.join(self.queue, name), data)
        return name

    def capture(self, cfg, endpoint, body):
        """Choose the name and publish under the same lock. Ask tailscale
        outside it, then honour any name another run has kept meanwhile."""
        candidate = None
        if cfg.auto_name and read_tailnet_name(self.name_path)[0] is None:
            candidate = tailnet_candidate()

        def publish():
            confirmed = True
            if cfg.auto_name:
                name, confirmed = read_tailnet_name(self.name_path)
                if name is None:
                    if not candidate:
                        raise ConfigError("no usable tailnet name and none kept")
                    name = candidate
                    self._write(self.name_path, encode({"name": name, "confirmed": False}))
                body["host"] = name
            data = encode_post(endpoint, body)
            if endpoint == "linux":
                self._add(endpoint, data, False)
                return
            if confirmed:
                return data, None, None
            queued = self._add(endpoint, data, True)
            guard = open(os.path.join(self.queue, queued), "rb")
            try:
                fcntl.flock(guard, fcntl.LOCK_EX)
            except OSError:
                guard.close()
                raise
            return data, queued, guard

        return self._locked(publish)

    def _locked(self, step):
        fd = self.spool_lock()
        try:
            return step()
        finally:
            os.close(fd)

    def snapshot(self):
        fd = self.spool_lock()
        try:
            return self.entries(self.queue)
        finally:
            os.close(fd)

    def read(self, name):
        path = os.path.join(self.queue, name)
        with open(path, "rb") as f:
            if name.endswith(".heartbeat.tried"):
                # The periodic run may have settled and unlinked the file
                # between open and flock. Under send.lock no retry can race us.
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.stat(path)
            return f.read()

    # Removing, marking and rejecting take the spool lock too, so a count or
    # a snapshot never sees a post in two places or half-moved.

    def remove(self, name):
        def step():
            try:
                os.unlink(os.path.join(self.queue, name))
            except FileNotFoundError:
                return
            self._sync_dir(self.queue)
        self._locked(step)

    def mark_tried(self, name):
        def step():
            if name.endswith(".new"):
                os.rename(os.path.join(self.queue, name),
                          os.path.join(self.queue, name[: -len("new")] + "tried"))
                self._sync_dir(self.queue)
        self._locked(step)

    def reject(self, name):
        def step():
            os.rename(os.path.join(self.queue, name), os.path.join(self.rejected, name))
            self._sync_dir(self.rejected)
            self._sync_dir(self.queue)
        self._locked(step)

    def reject_bytes(self, endpoint, data):
        fd = self.spool_lock()
        try:
            name = f"{self._next_sequence():020d}.{endpoint}.fresh"
            self._write(os.path.join(self.rejected, name), data)
        finally:
            os.close(fd)

    def counts(self):
        fd = self.spool_lock()
        try:
            return len(self.entries(self.queue)), len(self.entries(self.rejected))
        finally:
            os.close(fd)

    def sweep(self):
        """Remove temporary files a crash left behind."""
        self._locked(self._sweep)

    def _sweep(self):
        # Match _write's destination and UUID4 suffix in each directory.
        # Only linux posts split, and only fresh heartbeats bypass the queue.
        suffix = r"\.[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}"
        targets = (
            (self.state, r"sequence|tailnet-host\.json"),
            (self.queue, r"[0-9]{20}(?:[ab]*\.linux\.(?:new|tried)|\.heartbeat\.tried)"),
            (self.rejected, r"[0-9]{20}\.heartbeat\.fresh"),
        )
        cutoff = time.time() - STALE_TEMP
        for directory, target in targets:
            pattern = re.compile(rf"\.(?:{target}){suffix}")
            with os.scandir(directory) as entries:
                for entry in entries:
                    if not pattern.fullmatch(entry.name):
                        continue
                    try:
                        info = entry.stat(follow_symlinks=False)
                        if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                            os.unlink(entry.path)
                    except FileNotFoundError:
                        continue


def tailnet_candidate():
    try:
        result = subprocess.run(
            ["tailscale", "status", "--json", "--peers=false"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            check=True, timeout=TAILSCALE_TIMEOUT,
        )
        status = strict_json(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    node = status.get("Self") if isinstance(status, dict) else None
    dns = node.get("DNSName") if isinstance(node, dict) else None
    label = dns.split(".", 1)[0] if isinstance(dns, str) else None
    if host_name(label):
        return label.lower()
    return None


def read_tailnet_name(path):
    # A dangling link is unusable too. Only an absent entry permits lookup.
    try:
        os.lstat(path)
    except FileNotFoundError:
        return None, False
    try:
        with open(path, "rb") as f:
            kept = strict_json(f.read())
    except ValueError as e:
        raise ConfigError(f"invalid {path}: {e}") from e
    if (isinstance(kept, dict) and host_name(kept.get("name"))
            and isinstance(kept.get("confirmed"), bool)):
        return kept["name"], kept["confirmed"]
    raise ConfigError(f"invalid {path}")


def refresh_name(spool, refused, deadline):
    def current():
        name, confirmed = read_tailnet_name(spool.name_path)
        return name and not confirmed and name.lower() == refused

    if spool.refresh_tried or not current():
        return
    spool.refresh_tried = True
    if deadline is not None and deadline - time.monotonic() < TAILSCALE_TIMEOUT:
        return
    candidate = tailnet_candidate()
    if candidate and candidate != refused:
        def replace():
            if current():
                spool._write(spool.name_path, encode({"name": candidate, "confirmed": False}))

        spool._locked(replace)


def post_host(data):
    try:
        host = json.loads(data).get("host")
    except (ValueError, AttributeError):
        return None
    return host if isinstance(host, str) else None


def post_outcome(cfg, spool, endpoint, data, deadline=None):
    limit = REQUEST_MAX if deadline is None else min(REQUEST_MAX, deadline - time.monotonic())
    if limit <= 0:
        return KEEP
    status, answer = send(cfg, endpoint, data, limit)
    outcome = classify(endpoint, data, status, answer)
    if status == 403:
        name = post_host(data)
        if name is not None:
            spool.deferred.add(name.lower())
            if cfg.auto_name:
                try:
                    refresh_name(spool, name.lower(), deadline)
                except (OSError, ConfigError) as e:
                    warn(f"tailnet name refresh failed: {e}")
        return KEEP
    if outcome != DONE or not cfg.auto_name:
        return outcome
    name = post_host(data)

    def confirm():
        _, confirmed = read_tailnet_name(spool.name_path)
        if confirmed:
            # A previous rename may have succeeded but its directory sync failed.
            spool._sync_dir(spool.state)
        else:
            if not host_name(name):
                raise ConfigError("stored post has no usable host")
            spool._write(spool.name_path, encode({"name": name, "confirmed": True}))

    try:
        if name and name.lower() in spool.failed_confirmations:
            return KEEP
        spool._locked(confirm)
    except (OSError, ConfigError) as e:
        # Retry the same post so confirmation can still be made durable.
        warn(f"tailnet name confirmation failed: {e}")
        if name is not None:
            spool.failed_confirmations.add(name.lower())
            spool.deferred.add(name.lower())
        return KEEP
    return outcome


def _endpoint(name):
    return name.split(".")[1]


def _split(spool, name, data):
    """Write each half as a new post with a new id, then remove the original.
    The halves take the original's place in the queue."""
    post = json.loads(data)
    events = post["events"]
    half = len(events) // 2
    seq = name.split(".", 1)[0]
    for suffix, part in (("a", events[:half]), ("b", events[half:])):
        body = dict(post, id=str(uuid.uuid4()), sent=timestamp(), events=part)
        spool.add("linux", encode(body), sequence=seq + suffix)
    spool.remove(name)


def _settle(spool, name, data, outcome):
    if outcome == DONE:
        spool.remove(name)
    elif outcome == REJECT:
        spool.reject(name)
    elif outcome == SPLIT:
        _split(spool, name, data)
    else:
        spool.mark_tried(name)


def _deliver_once(cfg, spool, deadline, attempted):
    """Look again after each try for new posts, including split halves.
    Among retries, pass over deferred hosts and stop at the first other
    post that stays queued or was already tried this run."""
    skipped = set()
    while time.monotonic() < deadline:
        names = spool.snapshot()
        fresh = next((n for n in names if n.endswith(".new") and n not in attempted), None)
        for name in ([fresh] if fresh else names):
            if not fresh and not name.endswith(".tried"):
                continue
            if name in skipped:
                continue
            if time.monotonic() >= deadline:
                return
            try:
                data = spool.read(name)
            except FileNotFoundError:
                continue
            except BlockingIOError:
                return
            if not fresh:
                if spool.deferred and (post_host(data) or "").lower() in spool.deferred:
                    skipped.add(name)
                    continue
                if name in attempted or name.removesuffix("tried") + "new" in attempted:
                    return
            attempted.add(name)
            outcome = post_outcome(cfg, spool, _endpoint(name), data, deadline)
            _settle(spool, name, data, outcome)
            if not fresh and outcome == KEEP:
                if (post_host(data) or "").lower() not in spool.deferred:
                    return
                skipped.add(name)
            break
        else:
            return


def deliver(cfg, spool, lock, budget, attempted=None):
    """Send what is queued while holding `lock`, then hand over: after
    releasing it, look again, and if a post has never been tried, take the
    lock again (if nobody else has) and try it. A hook that failed to take
    the lock wrote its post before trying, so the holder or the next one
    sees it. `attempted` names posts already tried in this run."""
    deadline = time.monotonic() + budget
    attempted = set(attempted or ())
    while lock is not None:
        try:
            _deliver_once(cfg, spool, deadline, attempted)
        finally:
            os.close(lock)
        if time.monotonic() >= deadline:
            return
        if not any(n.endswith(".new") and n not in attempted for n in spool.snapshot()):
            return
        lock = spool.send_lock(0)


# ---------------------------------------------------------------- events


def text(value):
    """A daemon's string as valid UTF-8: bytes that are not (Python keeps
    them as surrogates in os.environ) become U+FFFD instead of failing the
    post's encoding before it is captured."""
    return value.encode("utf-8", "surrogateescape").decode("utf-8", "replace")


def zed_event(env):
    """The event for one zedlet run, or None for a class kvakk does not take."""
    cls = env.get("ZEVENT_CLASS", "")
    if cls not in ZED_CLASSES and not cls.startswith(ZED_PREFIX):
        return None
    eid = env.get("ZEVENT_EID", "")
    if not eid.isdigit():
        raise ValueError("ZEVENT_EID missing or not a number")
    secs, nsecs = env.get("ZEVENT_TIME_SECS", ""), env.get("ZEVENT_TIME_NSECS", "")
    if secs.isdigit() and nsecs.isdigit() and int(nsecs) < 1_000_000_000:
        when = timestamp(int(secs) * 1_000_000_000 + int(nsecs))
    else:
        when = timestamp()  # the hook's own time stands in for zed's
    e = {"source": "zed", "time": when, "class": cls, "eid": int(eid)}
    for field, var in (("pool", "ZEVENT_POOL"), ("pool_guid", "ZEVENT_POOL_GUID"),
                       ("vdev_path", "ZEVENT_VDEV_PATH"), ("vdev_state", "ZEVENT_VDEV_STATE_STR")):
        value = env.get(var, "")
        if value:
            e[field] = value
    if "pool_guid" in e:
        e["pool_guid"] = pool_guid(e["pool_guid"])
    return e


def pool_guid(value):
    """ZED's pool GUID (0x and 16 hex digits) in plain decimal, the spelling
    zpool list -Hp gives the heartbeat's pools, so one pool has one spelling.
    One that is not a 64-bit number goes as ZED gave it: the receiver hashes
    it as given, so a replayed event stays one event."""
    digits = value[2:] if value[:2] in ("0x", "0X") else None
    if digits and all(c in "0123456789abcdefABCDEF" for c in digits):
        number = int(digits, 16)
        if number < 1 << 64:
            return str(number)
    warn(f"ZEVENT_POOL_GUID {value!r} not understood; sent as given")
    return value


def smartd_event(env):
    """The event for one smartd warning. SMARTD_DEVICESTRING carries the
    controller qualifier (`-d megaraid,N` and the like) that SMARTD_DEVICE
    lacks, so disks behind one controller stay apart."""
    return {
        "source": "smartd",
        "time": timestamp(),
        "device": env.get("SMARTD_DEVICESTRING") or env.get("SMARTD_DEVICE", ""),
        "failtype": env.get("SMARTD_FAILTYPE", ""),
        "message": env.get("SMARTD_MESSAGE", ""),
    }


def hook(cfg, event):
    """Write the event's post into the queue, then try it if the send lock is
    free. Never longer than HOOK_BUDGET."""
    spool = Spool(cfg.state)
    spool.capture(cfg, "linux", envelope(cfg, events=[event]))
    deliver(cfg, spool, spool.send_lock(0), HOOK_BUDGET)


# ---------------------------------------------------------------- heartbeat


class ReadError(Exception):
    """Why a storage reading could not be taken."""


STUCK = "an earlier reading is still stuck"


def reason(e):
    """An error's text for the wire: the failure first, one line, bounded.
    Without the path an OSError adds; the entry names its resource itself."""
    text = getattr(e, "strerror", None) or str(e)
    return " ".join(text.split())[:ERROR_MAX] or "failed without saying why"


def _start(cfg, target, argv, out, err):
    """Start a reading's process, writing to the files `out` and `err`. It
    alone inherits the lock on its target, named by the configured spelling
    so nothing here touches a path that may hang, and the kernel frees that
    only once the process is gone. One that no kill can end thus stays the
    only one for its target."""
    name = hashlib.sha256(target.encode()).hexdigest()
    lock = os.open(os.path.join(cfg.state, "probes", name),
                   os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReadError(STUCK) from None
        return subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err, pass_fds=(lock,),
            # An alarm outlives exec: it ends the process if this one dies
            # before it can.
            preexec_fn=lambda: signal.alarm(math.ceil(READ_TIMEOUT + REAP_WAIT) + 5))
    finally:
        os.close(lock)


def _output():
    """A file in memory for a reading's output. The kernel refuses a write
    past OUTPUT_MAX, so nothing can fill the memory; and unlike a pipe, none
    has to be drained while waiting, whoever still holds it open."""
    f = open(os.memfd_create("reading", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING), "w+b")
    try:
        os.ftruncate(f.fileno(), OUTPUT_MAX)
        fcntl.fcntl(f, fcntl.F_ADD_SEALS, fcntl.F_SEAL_GROW)
    except OSError:
        f.close()
        raise
    return f


def _written(f):
    """A reading's output, and whether some of it may have been refused: a
    write that does not fit is refused whole, so half full is taken as full."""
    # The process wrote through this same open file, so its place is ours.
    size = os.lseek(f.fileno(), 0, os.SEEK_CUR)
    return os.pread(f.fileno(), size, 0).decode("utf-8", "replace"), size > OUTPUT_MAX // 2


def _wait(processes, deadline):
    """The processes still running at the deadline."""
    while running := [p for p in processes if p.poll() is None]:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        time.sleep(min(0.02, left))
    return running


def _run(cfg, wanted):
    """Run each target's command, all at once under one deadline. By target,
    the exception that kept it from starting, or (what went wrong or None,
    its output, only whole lines where it was cut off)."""
    with contextlib.ExitStack() as files:
        deadline = time.monotonic() + READ_TIMEOUT
        results, started = {}, {}
        for target, argv in wanted.items():
            try:
                if time.monotonic() >= deadline:
                    raise ReadError("no time was left to read it")
                out = files.enter_context(_output())
                err = files.enter_context(_output())
                started[target] = _start(cfg, target, argv, out, err), out, err
            except (OSError, ValueError, ReadError, subprocess.SubprocessError) as e:
                results[target] = e
        processes = [process for process, _, _ in started.values()]
        overdue = _wait(processes, deadline)
        for process in overdue:
            process.kill()
        # One still there after this is abandoned, with its lock.
        _wait(overdue, time.monotonic() + REAP_WAIT)
        for target, (process, out, err) in started.items():
            (out, out_full), (err, err_full) = _written(out), _written(err)
            full = out_full or err_full
            error = None
            if full:
                error = "wrote too much"
            elif process in overdue:
                error = f"timed out after {READ_TIMEOUT:g} seconds"
            elif process.returncode != 0:
                error = f"exited {process.returncode}: {err.strip()}".removesuffix(": ")
            if full or process in overdue:
                out = out[:out.rfind("\n") + 1]
            results[target] = error, out
        return results


def _pool(line):
    """One line of the listing as an entry. A pool whose capacity cannot be
    read keeps its health: zpool prints "-" for the capacity of a pool it
    cannot open, beside FAULTED."""
    parts = line.split("\t")
    if len(parts) != 4:
        return None
    name, guid, health, cap = parts
    # Where a pool's properties cannot be fetched, "-" stands for these too.
    if not name or not (guid.isascii() and guid.isdigit()) or health in ("", "-"):
        return None
    pool = {"name": name, "guid": guid, "health": health}
    digits = cap.removesuffix("%")
    if digits.isascii() and digits.isdigit() and len(digits) <= 3 and int(digits) <= 100:
        pool["used"] = int(digits)
    else:
        pool["error"] = reason(ReadError(f"zpool gives the capacity as {cap!r}"))
    return pool


def _select(pools):
    """The pools one heartbeat can carry, each name and guid once, and how
    many were left out. Those not ONLINE are taken first."""
    kept, names, guids, size = [], set(), set(), 0
    for i in sorted(range(len(pools)), key=lambda i: pools[i]["health"] == "ONLINE"):
        pool = pools[i]
        cost = len(encode(pool)) + 1
        if (pool["name"] in names or pool["guid"] in guids
                or len(kept) == RESOURCES_MAX or size + cost > RESOURCES_BYTES):
            continue
        kept.append(i)
        names.add(pool["name"])
        guids.add(pool["guid"])
        size += cost
    return [pools[i] for i in sorted(kept)], len(pools) - len(kept)


def read_pools(cfg, result):
    """The pools in what zpool answered, and why the list is not whole. Both
    None on a host without ZFS; no pools but an error when none was read."""
    if isinstance(result, Exception):
        if (isinstance(result, FileNotFoundError) and not cfg.pools_expected
                and not os.path.isdir(ZFS_MODULE)):
            return None, None
        if isinstance(result, ReadError):
            return None, reason(result)
        return None, reason(ReadError(f"zpool could not run: {reason(result)}"))
    error, out = result
    problems = []
    pools = []
    lines = out.splitlines()
    for line in lines:
        pool = _pool(line)
        if pool is None:
            warn(f"zpool list line not understood: {line!r}")
        else:
            pools.append(pool)
    if len(pools) < len(lines):
        problems.append(f"lines of zpool list not understood: {len(lines) - len(pools)}")
    pools, left = _select(pools)
    if left:
        problems.append(f"pools left out (a name or guid twice, or too many): {left}")
    if error is not None:
        problems.append(f"zpool {error}")  # last, since it can be long
    if not problems:
        return pools, None
    return pools or None, reason(ReadError("; ".join(problems)))


def _mount_id(fd):
    with open(f"/proc/self/fdinfo/{fd}", "rb") as info:
        for line in info:
            if line.startswith(b"mnt_id:"):
                return int(line.split(b":", 1)[1])
    raise OSError("mount ID unavailable")


def _mounted_stats(mount):
    # Pin the mount through the final lookup so its ID cannot be reused.
    # Resolve .. from that very directory. A bind mount crosses a mount
    # boundary even on the same device; at / the parent is itself.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(mount, flags)
    try:
        identity = _mount_id(fd)
        parent = os.open("..", flags, dir_fd=fd)
        try:
            if _mount_id(parent) == identity and not os.path.sameopenfile(fd, parent):
                raise OSError("not mounted")
        finally:
            os.close(parent)
        stats = os.fstatvfs(fd)
        current = os.open(mount, flags)
        try:
            if _mount_id(current) != identity or not os.path.sameopenfile(fd, current):
                raise OSError("mount changed while measured")
        finally:
            os.close(current)
        return stats
    finally:
        os.close(fd)


def measure(mount):
    """The fill of a mount point that is mounted now, as df counts it: used
    over used plus what an unprivileged user may still write, rounded up. Or
    why there is none. One not mounted is never measured: statvfs would read
    the filesystem underneath."""
    try:
        st = _mounted_stats(mount)
    except (OSError, ValueError) as e:
        return {"error": reason(e)}
    used = st.f_blocks - st.f_bfree
    total = used + st.f_bavail
    if used < 0 or total <= 0:
        return {"error": "it reports no size"}
    return {"used": min(100, math.ceil(100 * used / total))}


def read_fill(result):
    """What a measure process answered."""
    if isinstance(result, Exception):
        return {"error": reason(result)}
    error, out = result
    try:
        if error is None:
            return json.loads(out)
    except ValueError:
        error = "gave no answer"
    return {"error": reason(ReadError(f"measuring it {error}"))}


def storage(cfg):
    """The heartbeat's storage members. What could not be read is tried once
    more, since a mount can still be coming up after a boot and a loaded host
    can be slow; a listing that gave any pool is kept as it is."""
    zpool = "zpool"
    wanted = {}
    if cfg.zpool:
        wanted[zpool] = cfg.zpool + ["list", "-Hp", "-o", "name,guid,health,capacity"]
    for m in cfg.filesystems:
        wanted[f"mount {m}"] = [sys.executable, os.path.abspath(__file__), "measure", m]

    def read(targets):
        return {t: read_pools(cfg, r) if t == zpool else read_fill(r)
                for t, r in _run(cfg, targets).items()}

    def failed(target):
        if target == zpool:
            pools, error = got[target]
            return error is not None and pools is None
        return "error" in got[target]

    got = read(wanted)
    again = {t: argv for t, argv in wanted.items() if failed(t)}
    if again:
        time.sleep(READ_RETRY)
        # A first try still running keeps its own reason: that says more.
        stuck = {zpool: (None, STUCK)}
        got.update({t: r for t, r in read(again).items()
                    if r != stuck.get(t, {"error": STUCK})})
    content = {}
    if cfg.zpool:
        pools, error = got[zpool]
        if pools is not None:
            content["pools"] = pools
        if error is not None:
            warn(f"pools: {error}")
            content["pools_error"] = error
    if cfg.filesystems:
        content["filesystems"] = [
            {"mount": m, **got[f"mount {m}"]} for m in cfg.filesystems]
    for entry in content.get("pools", []) + content.get("filesystems", []):
        if "error" in entry:
            warn(f"{entry.get('mount') or entry.get('name')}: {entry['error']}")
    return content


def heartbeat_body(cfg, spool):
    content = storage(cfg)
    queue, rejected = spool.counts()
    content["queue"] = queue
    content["rejected"] = rejected
    content["version"] = {"reporter": {"name": NAME, "version": VERSION}}
    # `sent` is stamped after collecting, just before sending.
    return envelope(cfg, **content)


def periodic(cfg):
    """Send the fresh heartbeat first, then drain. Return None if another
    periodic run already holds the lock."""
    spool = Spool(cfg.state)
    lock = spool.periodic_lock()
    if lock is None:
        return None
    try:
        return _periodic(cfg, spool)
    finally:
        os.close(lock)


def encode_post(endpoint, body):
    data = encode(body)
    if len(data) <= POST_MAX:
        return data
    if endpoint == "linux":
        # A single event cannot be split.
        event = body["events"][0]
        body["events"] = [{k: v[:4096] if isinstance(v, str) else v for k, v in event.items()}]
    return encode(body)


def _periodic(cfg, spool):
    spool.sweep()
    data, queued, guard = spool.capture(cfg, "heartbeat", heartbeat_body(cfg, spool))
    tried = set()
    try:
        outcome = post_outcome(cfg, spool, "heartbeat", data)
        if queued:
            tried.add(queued)
            _settle(spool, queued, data, outcome)
        elif outcome == KEEP:
            tried.add(spool.add("heartbeat", data, tried=True))
        elif outcome == REJECT:
            spool.reject_bytes("heartbeat", data)
    finally:
        if guard:
            guard.close()
    deliver(cfg, spool, spool.send_lock(LOCK_WAIT), RUN_BUDGET, tried)
    return outcome


# ---------------------------------------------------------------- main


def main(argv):
    if len(argv) == 3 and argv[1] == "measure":
        print(json.dumps(measure(argv[2])))
        return 0
    if len(argv) != 2 or argv[1] not in ("zed", "smartd", "heartbeat"):
        warn("usage: kvakk_linux.py zed|smartd|heartbeat")
        return 2
    try:
        cfg = load_config()
        return report(cfg, argv[1])
    except (OSError, ValueError, ConfigError) as e:
        warn(str(e))
        return 1


def report(cfg, mode):
    env = {k: text(v) for k, v in os.environ.items()}
    if mode == "zed":
        try:
            event = zed_event(env)
        except ValueError as e:
            warn(f"{e}; nothing sent")
            return 1
        if event is not None:
            hook(cfg, event)
    elif mode == "smartd":
        hook(cfg, smartd_event(env))
    else:
        outcome = periodic(cfg)
        return 0 if outcome in (DONE, None) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
