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
  zpool = ["zpool"]                    # the default; the zpool command to run

For the tailnet listener, set tailnet = true and use an http receiver base
URL (without /v1/). The reporter connects directly and sends no token. Set
host for a pinned name, or omit it to derive the first label of Self.DNSName
from tailscale status --json. The state directory keeps the candidate in
tailnet-host.json, and a stored answer confirms the name from that post.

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

The fresh heartbeat is sent before it is written anywhere, and is queued only
when its answer leaves it unacknowledged; one lost to a crash in flight is
not resent, and the next run's heartbeat replaces it.

What a host needs, besides the config:
  zed.d:   zed.d/all-kvakk.sh linked into zed's zedlet directory.
  smartd:  DEVICESCAN ... -m <nomailer> -M exec /path/to/kvakk-smartd
  timer:   kvakk-linux-heartbeat.service and .timer, every 5 minutes.
"""

import datetime
import errno
import fcntl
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
VERSION = "1.1.0"
SENDER = f"{NAME} {VERSION}"

CONFIG = "/etc/kvakk/linux.toml"
STATE = "/var/lib/kvakk-linux"

POST_MAX = 512 * 1024  # the contract's client-side size, under kvakk's 1 MiB
ANSWER_MAX = 64 * 1024
REQUEST_MAX = 10.0  # seconds for one request, the whole of it
HOOK_BUDGET = 20.0
RUN_BUDGET = 120.0
LOCK_WAIT = 60.0
ZPOOL_TIMEOUT = 30.0
TAILSCALE_TIMEOUT = 5.0
STALE_TEMP = 3600.0
RESOURCES_MAX = 100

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
        self.auto_name = self.tailnet and self.host is None
        self.token = None if self.tailnet else raw.get("token")
        self.state = raw.get("state", STATE)
        self.filesystems = raw.get("filesystems", [])
        self.zpool = raw.get("zpool", ["zpool"])
        for key, value in (("url", self.url), ("state", self.state)):
            if not isinstance(value, str) or not value:
                raise ConfigError(f"{key} must be a non-empty string")
        if self.tailnet:
            if not self.auto_name and not host_name(self.host):
                raise ConfigError("host must be a kvakk host name")
        else:
            for key, value in (("host", self.host), ("token", self.token)):
                if not isinstance(value, str) or not value:
                    raise ConfigError(f"{key} must be a non-empty string")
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
        if (not isinstance(self.zpool, list) or not self.zpool
                or not all(isinstance(a, str) and a for a in self.zpool)):
            raise ConfigError("zpool must be a non-empty list of strings")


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
    """queue/ and rejected/ under the state directory.

    A queued post is a file named <sequence>.<endpoint>.<new|tried>, holding
    the post's bytes as first written. The sequence is taken under the short
    spool lock, and the file is complete and synced before it gets its name,
    so the names' order is the order posts were written. "new" means never
    attempted. Only the holder of the send lock renames or removes queued
    files."""

    def __init__(self, state):
        self.state = state
        self.queue = os.path.join(state, "queue")
        self.rejected = os.path.join(state, "rejected")
        # The state directory's parent must exist; the reporter creates only
        # the state directory and its two below. Their entries are synced on
        # every start, not only by the process that made them, since a post
        # is durable only once the directories holding it are.
        for d in (state, self.queue, self.rejected):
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
        fd = self.spool_lock()
        try:
            seq = f"{self._next_sequence():020d}" if sequence is None else sequence
            name = f"{seq}.{endpoint}.{'tried' if tried else 'new'}"
            if sequence is not None and any(
                    n.split(".", 1)[0] == seq for n in self.entries(self.queue)):
                # A split interrupted by a crash, done again: the half
                # already written keeps its id.
                return name
            self._write(os.path.join(self.queue, name), data)
            return name
        finally:
            os.close(fd)

    def _locked(self, step):
        fd = self.spool_lock()
        try:
            step()
        finally:
            os.close(fd)

    def snapshot(self):
        fd = self.spool_lock()
        try:
            return self.entries(self.queue)
        finally:
            os.close(fd)

    def read(self, name):
        with open(os.path.join(self.queue, name), "rb") as f:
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
    try:
        with open(path, "rb") as f:
            kept = strict_json(f.read())
    except (FileNotFoundError, ValueError):
        return None, False
    if isinstance(kept, dict) and host_name(kept.get("name")):
        return kept["name"], kept.get("confirmed") is True
    return None, False


def resolve_tailnet_name(spool):
    path = os.path.join(spool.state, "tailnet-host.json")
    name, confirmed = read_tailnet_name(path)
    if confirmed:
        return name
    candidate = tailnet_candidate()
    # Never hold the spool lock while asking tailscale. A stored answer
    # handled while it ran takes precedence over the candidate.
    fd = spool.spool_lock()
    try:
        name, confirmed = read_tailnet_name(path)
        if confirmed:
            return name
        if candidate and candidate != name:
            spool._write(path, encode({"name": candidate, "confirmed": False}))
        if candidate:
            return candidate
        if name:
            warn(f"tailnet name unavailable; using the kept candidate {name}")
            return name
    finally:
        os.close(fd)
    raise ConfigError("no tailnet name: tailscale gives no usable name and none is kept")


def post_outcome(cfg, spool, endpoint, data, limit=REQUEST_MAX):
    status, answer = send(cfg, endpoint, data, limit)
    outcome = classify(endpoint, data, status, answer)
    if outcome != DONE or not cfg.auto_name:
        return outcome
    name = json.loads(data).get("host")
    if not host_name(name):
        return outcome
    path = os.path.join(spool.state, "tailnet-host.json")

    def confirm():
        _, confirmed = read_tailnet_name(path)
        if not confirmed:
            spool._write(path, encode({"name": name, "confirmed": True}))

    try:
        spool._locked(confirm)
    except OSError as e:
        # Retry the same post so confirmation can still be made durable.
        warn(f"tailnet name confirmation failed: {e}")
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


def _attempt(cfg, spool, name, deadline):
    """One try of a queued post within the time left; its outcome, or None
    if no time is left or the file has gone."""
    left = deadline - time.monotonic()
    if left <= 0:
        return None
    try:
        data = spool.read(name)
    except FileNotFoundError:
        return None
    endpoint = _endpoint(name)
    outcome = post_outcome(cfg, spool, endpoint, data, min(REQUEST_MAX, left))
    _settle(spool, name, data, outcome)
    return outcome


def _deliver_once(cfg, spool, deadline, attempted):
    """Under the send lock, one post at a time, looking again before each:
    the oldest never-tried post if there is one, else the oldest tried one,
    stopping at the first tried post that stays queued or was tried already
    in this run. Looking again lets a post captured meanwhile, or the halves
    of a split, go before younger retries."""
    while time.monotonic() < deadline:
        names = spool.snapshot()
        fresh = [n for n in names if n.endswith(".new") and n not in attempted]
        if fresh:
            attempted.add(fresh[0])
            _attempt(cfg, spool, fresh[0], deadline)
            continue
        tried = [n for n in names if n.endswith(".tried")]
        if not tried:
            return
        name = tried[0]
        if name in attempted or name[: -len("tried")] + "new" in attempted:
            return
        attempted.add(name)
        if _attempt(cfg, spool, name, deadline) in (None, KEEP):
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
    body = encode(envelope(cfg, events=[event]))
    if len(body) > POST_MAX:
        # One event cannot be split; cut every string the daemon gave, which
        # brings one event far below the limit.
        event = {k: v[:4096] if isinstance(v, str) else v for k, v in event.items()}
        body = encode(envelope(cfg, events=[event]))
    spool = Spool(cfg.state)
    spool.add("linux", body)
    deliver(cfg, spool, spool.send_lock(0), HOOK_BUDGET)


# ---------------------------------------------------------------- heartbeat


def pools(cfg):
    """The pools as zpool lists them, or None when it could not be asked."""
    try:
        r = subprocess.run(cfg.zpool + ["list", "-Hp", "-o", "name,guid,health,capacity"],
                           capture_output=True, text=True, errors="replace",
                           timeout=ZPOOL_TIMEOUT, check=False)
    except FileNotFoundError:
        return None
    except OSError as e:
        warn(f"zpool could not run: {e}; pools left out")
        return None
    except subprocess.TimeoutExpired:
        warn("zpool list timed out; pools left out")
        return None
    if r.returncode != 0:
        warn(f"zpool list failed ({r.returncode}): {r.stderr.strip()}; pools left out")
        return None
    out, seen = [], set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not all(parts[:3]):
            warn(f"zpool list line not understood: {line!r}")
            continue
        name, guid, health, cap = parts
        try:
            used = int(cap.rstrip("%"))
        except ValueError:
            warn(f"pool {name}: capacity {cap!r} not understood")
            continue
        if not 0 <= used <= 100 or name in seen or guid in seen:
            warn(f"pool {name}: left out ({cap!r})")
            continue
        seen.update((name, guid))
        out.append({"name": name, "guid": guid, "health": health, "used": used})
    if len(out) > RESOURCES_MAX:
        warn(f"more than {RESOURCES_MAX} pools; the rest left out")
        out = out[:RESOURCES_MAX]
    return out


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


def filesystems(cfg):
    """Fill of each watched mount point that is mounted now, as df counts it:
    used over used plus what an unprivileged user may still write, rounded
    up. A mount point not mounted is left out, never measured: statvfs would
    read the filesystem underneath."""
    out = []
    for mount in cfg.filesystems:
        try:
            st = _mounted_stats(mount)
        except (OSError, ValueError) as e:
            warn(f"{mount}: {e}; left out")
            continue
        used = st.f_blocks - st.f_bfree
        total = used + st.f_bavail
        if total <= 0:
            continue
        out.append({"mount": mount, "used": min(100, math.ceil(100 * used / total))})
    return out


def heartbeat_body(cfg, spool):
    content = {}
    p = pools(cfg)
    if p is not None:
        content["pools"] = p
    if cfg.filesystems:
        content["filesystems"] = filesystems(cfg)
    queue, rejected = spool.counts()
    content["queue"] = queue
    content["rejected"] = rejected
    content["version"] = {"reporter": {"name": NAME, "version": VERSION}}
    # `sent` is stamped after collecting, just before sending.
    return envelope(cfg, **content)


def periodic(cfg):
    """The fresh heartbeat first, outside the queue, queued only if its
    answer leaves it unacknowledged; then the queue. Return None if another
    periodic run already holds the lock."""
    spool = Spool(cfg.state)
    lock = spool.periodic_lock()
    if lock is None:
        return None
    try:
        return _periodic(cfg, spool)
    finally:
        os.close(lock)


def _periodic(cfg, spool):
    spool.sweep()
    body = heartbeat_body(cfg, spool)
    data = encode(body)
    if len(data) > POST_MAX:
        # Only readings with absurdly long names get here; without them the
        # heartbeat still proves the host alive, and leaving them out ends
        # nothing at kvakk.
        warn("heartbeat over the post size; pools and filesystems left out")
        body.pop("pools", None)
        body.pop("filesystems", None)
        data = encode(body)
    outcome = post_outcome(cfg, spool, "heartbeat", data)
    tried = set()
    if outcome == KEEP:
        tried.add(spool.add("heartbeat", data, tried=True))
    elif outcome == REJECT:
        spool.reject_bytes("heartbeat", data)
    deliver(cfg, spool, spool.send_lock(LOCK_WAIT), RUN_BUDGET, tried)
    return outcome


# ---------------------------------------------------------------- main


def main(argv):
    if len(argv) != 2 or argv[1] not in ("zed", "smartd", "heartbeat"):
        warn("usage: kvakk_linux.py zed|smartd|heartbeat")
        return 2
    try:
        cfg = load_config()
        if cfg.auto_name:
            cfg.host = resolve_tailnet_name(Spool(cfg.state))
    except (OSError, ValueError, ConfigError) as e:
        warn(f"config: {e}")
        return 1
    env = {k: text(v) for k, v in os.environ.items()}
    if argv[1] == "zed":
        try:
            event = zed_event(env)
        except ValueError as e:
            warn(f"{e}; nothing sent")
            return 1
        if event is not None:
            hook(cfg, event)
    elif argv[1] == "smartd":
        hook(cfg, smartd_event(env))
    else:
        outcome = periodic(cfg)
        return 0 if outcome in (DONE, None) else 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
