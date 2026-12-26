#!/usr/bin/env python3
"""Drives the repeatable parts of kvakk's first live test session.

The checks follow reference/protocol.md and reference/delivery.md. Python 3 standard
library only, so it runs on any host that has python3.

  scripts/session.py local [--bin target/debug/kvakk]
      Stage 1. Starts kvakk in a fresh scratch root under .test-scratch/
      (its own config with generated tokens, its own HOME so the restart flag
      never touches the real one), posts every hand-post case, and checks the
      answer, the store's bytes, the messages the ntfy feed gained and the
      journal (kvakk's stderr, captured in the scratch root). Then the
      slow-connection cases, a restart with replay, and shutdown. The tailnet
      case uses Linux unshare and ip in a private network namespace. Exits 1 on
      any failed check. The scratch root is left for inspection.

  scripts/session.py claims [--bin target/debug/kvakk] [--alerts 3]
      Opens a shell on a machine that may claim, to try kvakk open, claim,
      resolve and the rest by hand, with no tailnet: kvakk runs in a fresh
      scratch root in a private network namespace (Linux unshare and ip), a
      stand-in for tailscaled knows the shell's side as the pinned machine
      "ops", and a few alerts are posted. KVAKK_TO, HOME and PATH are set in
      the shell, which starts in the receiver's directory, so kvakk
      --verdicts works there too. Leaving the shell stops kvakk.

  scripts/session.py remote --url https://kvakk.example.org --host server-01 \
      --token-file F [--ntfy-token-file F] [--alerting]
      Stage 2. A heartbeat over HTTPS, then a table of probes: no token gets
      401 from kvakk, the ntfy token on its own paths 200, and either token
      on a forbidden path 403 (these alert, so only with --alerting).

  scripts/session.py beat --url URL --host server-01 --token-file F [--every 300]
      [--no-defender]
      Posts fresh healthy heartbeats, once or every N seconds, to keep a host
      alive (or stop it and let it go silent) during the timed checks.

What stays with a human: the phone, the clock-step run, JSON stream lifetime,
WebSocket pongs, the digest, and an R5 summary after an hour.
"""

import argparse
import datetime
import hashlib
import http.client
import http.server
import json
import os
import secrets
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
DEFENDER_P = "Microsoft-Windows-Windows Defender"
EVENTLOG_P = "Microsoft-Windows-Eventlog"
AUDITING_P = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
SYSMON_P = "Microsoft-Windows-Sysmon"
FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
FIREWALL_P = "Microsoft-Windows-Windows Firewall With Advanced Security"
SENDER = "kvakk-sender"
DEFENDER_KEY = "HKLM\\SOFTWARE\\Microsoft\\Windows Defender"
POLICY_KEY = "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager"


# ---------------------------------------------------------------- wire helpers


def now(offset=0.0):
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=offset)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def token():
    """64 hex digits: the contract's hex spelling of 32 random bytes."""
    return secrets.token_hex(32)


def dumps(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


class Endpoint:
    """One base URL: http://127.0.0.1:PORT locally, https://... remotely."""

    def __init__(self, url):
        u = urllib.parse.urlsplit(url)
        self.https = u.scheme == "https"
        self.host = u.hostname
        self.port = u.port or (443 if self.https else 80)

    def connect(self, timeout=30):
        if self.https:
            return http.client.HTTPSConnection(
                self.host, self.port, timeout=timeout, context=ssl.create_default_context()
            )
        return http.client.HTTPConnection(self.host, self.port, timeout=timeout)

    def request(self, method, path, body=None, bearer=None, timeout=30):
        """(status, body bytes). http.client never follows redirects, so a
        proxy's own answer is seen as it is."""
        headers = {}
        if bearer is not None:
            headers["Authorization"] = f"Bearer {bearer}"
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn = self.connect(timeout)
        try:
            conn.request(method, path, body=body, headers=headers)
            r = conn.getresponse()
            return r.status, r.read()
        finally:
            conn.close()


def heartbeat(host, defender=True, **extra):
    body = {
        "id": str(uuid.uuid4()),
        "host": host,
        "sender": "kvakk-session 1",
        "sent": now(),
        "queue": 0,
        "rejected": 0,
    }
    if defender:
        body["defender"] = {
            "realtime": True,
            "behavior": True,
            "tamper": True,
            "signatures": now(-3600),
            "threats": 0,
        }
    body.update(extra)
    return body


def events_post(host, events):
    return {
        "id": str(uuid.uuid4()),
        "host": host,
        "sender": "kvakk-session 1",
        "sent": now(),
        "events": events,
    }


_record = [1000]


def event(channel, provider, number, fields, level=4, message=None):
    _record[0] += 1
    e = {
        "channel": channel,
        "provider": provider,
        "id": number,
        "record": _record[0],
        "time": now(),
        "level": level,
        "fields": [list(p) for p in fields],
    }
    if message is not None:
        e["message"] = message
    return e


# ------------------------------------------------------------------ the checks


class Failed(Exception):
    pass


class Report:
    def __init__(self):
        self.failures = []
        self.case = ""

    def start(self, name):
        self.case = name
        print(f"\n== {name}")

    def check(self, ok, what):
        mark = "ok  " if ok else "FAIL"
        print(f"  {mark} {what}")
        if not ok:
            self.failures.append(f"{self.case}: {what}")
        return ok


# --------------------------------------------------------------- local session


class Local:
    """One kvakk process over one scratch root."""

    HOSTS = {
        # name: (defender, tamper)
        "qa": (True, True),
        "lab-02": (True, False),
        "mon": (False, None),
        "mon2": (False, None),
        # The Linux reporter's host (reporters/linux/kvakk_linux.py).
        "lnx": (False, None),
        # The Windows sender's host (reporters/windows/kvakk-sender.ps1).
        "win": (True, True),
    }
    # Config accounts are exact DOMAIN\name; the logons below use the fixture domain.
    EXCLUDED = "svc-import"
    STAFF = "user"

    def __init__(self, binary, report, tailnet=False):
        self.report = report
        self.binary = os.path.abspath(binary)
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.root = os.path.join(ROOT, ".test-scratch", f"session-{stamp}" + ("-tailnet" if tailnet else ""))
        os.makedirs(os.path.join(self.root, "data"))
        self.tokens = {h: token() for h in self.HOSTS}
        self.ntfy = token()
        self.port = free_port()
        self.api = Endpoint(f"http://127.0.0.1:{self.port}")
        self.api6 = Endpoint(f"http://[::1]:{self.port}")
        self.log_path = os.path.join(self.root, "kvakk.stderr")
        self.store = os.path.join(self.root, "data", "store")
        self.proc = None
        self.seen = []
        self.write_config(tailnet)

    def write_config(self, tailnet):
        lines = []
        if tailnet == "claims":
            lines += ["[[machine]]", 'name = "ops"', 'node = "session-node"', "claims = true", ""]
        for name, (defender, tamper) in self.HOSTS.items():
            lines += ["[[host]]", f'name = "{name}"', f'token = "{self.tokens[name]}"']
            if not defender:
                lines.append("defender = false")
            elif tamper is False:
                lines.append("tamper = false")
            if name == "qa":
                lines.append(f'staff = ["LAB\\\\{self.STAFF}"]')
            lines.append("")
        lines += ["[ntfy]", f'token = "{self.ntfy}"', ""]
        lines += ["[logins]", f'exclude = ["LAB\\\\{self.EXCLUDED}"]', ""]
        lines += ["[timing]", "gap_grace_minutes = 1", ""]
        if tailnet:
            whois = os.path.join(self.root, "whois.sock")
            lines += ["[tailnet]", f'listen = "{TAILNET_IP}:{self.port}"',
                      f"socket = {json.dumps(whois)}", 'owner = "test@example.invalid"',
                      "[tailnet.classes]", '"tag:session" = "server"', ""]
        with open(os.path.join(self.root, "config.toml"), "w") as f:
            f.write("\n".join(lines))

    # -- process

    def env(self):
        e = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "TZ")}
        e["HOME"] = self.root
        e["PORT"] = str(self.port)
        return e

    def status(self):
        r = subprocess.run(
            [self.binary, "--status"], cwd=self.root, env=self.env(),
            capture_output=True, text=True, check=False,
        )
        return r.stdout + r.stderr

    def start(self):
        started = self.journal().count("listening on") if os.path.exists(self.log_path) else 0
        log = open(self.log_path, "a")
        self.proc = subprocess.Popen(
            [self.binary], cwd=self.root, env=self.env(),
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise Failed(f"kvakk exited at start with {self.proc.returncode}; see {self.log_path}")
            if self.journal().count("listening on") > started:
                return
            time.sleep(0.2)
        raise Failed("kvakk printed no startup line within 30 seconds")

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        try:
            return self.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise Failed("kvakk did not stop within 60 seconds of SIGTERM")

    def journal(self):
        with open(self.log_path, encoding="utf-8", errors="replace") as f:
            return f.read()

    def store_bytes(self):
        try:
            with open(self.store, "rb") as f:
                return f.read()
        except FileNotFoundError:
            return b""

    # -- wire

    def post(self, path, body, host=None, raw=None, bearer=None, api=None):
        data = raw if raw is not None else dumps(body)
        if bearer is None:
            bearer = self.tokens[host or body["host"]]
        status, answer = (api or self.api).request("POST", path, body=data, bearer=bearer)
        try:
            parsed = json.loads(answer) if answer else None
        except ValueError:
            parsed = None
        return status, parsed, data

    def poll(self, since="all"):
        status, body = self.api.request(
            "GET", f"/alerts/json?poll=1&since={since}", bearer=self.ntfy
        )
        if status != 200:
            raise Failed(f"poll answered {status}")
        out = []
        for line in body.decode().splitlines():
            m = json.loads(line)
            if m.get("event") == "message":
                out.append(m)
        return out

    def fresh_messages(self):
        """Messages not seen before, in publication order. Digests are
        scheduled, not caused by a case, and are set aside."""
        new = [m for m in self.poll() if m["id"] not in {s["id"] for s in self.seen}]
        self.seen += new
        for m in new:
            text = m["message"]
            shown = text if len(text) < 600 else text[:300] + " ... " + text[-200:]
            print(f"    [p{m['priority']} {m['tags'][0]}] {shown}")
        return [m for m in new if m["tags"] != ["calendar"]]

    # -- assertion helpers

    def expect_answer(self, status, answer, want_status, post=None, new=None, known=None):
        r = self.report
        r.check(status == want_status, f"answered {want_status} (got {status})")
        if want_status != 200 or answer is None:
            return
        r.check(answer.get("ok") is True, "answer has ok true")
        if post is not None:
            r.check(answer.get("id") == post["id"], "answer echoes the post id")
        if new is not None:
            r.check(answer.get("new") == new and answer.get("known") == known,
                    f"new {new}, known {known} (got {answer.get('new')}, {answer.get('known')})")

    def expect_stored(self, data, times=1):
        n = self.store_bytes().count(data)
        self.report.check(n == times, f"the store holds the request body {times} time(s) (found {n})")

    def expect_messages(self, count, priority=None, tag=None, contains=(), absent=()):
        msgs = self.fresh_messages()
        r = self.report
        r.check(len(msgs) == count, f"{count} new message(s) (got {len(msgs)})")
        for m in msgs:
            if priority is not None:
                r.check(m["priority"] == priority, f"priority {priority} (got {m['priority']})")
            if tag is not None:
                r.check(m["tags"] == [tag], f"tag {tag} (got {m['tags']})")
        text = "\n".join(m["message"] + "\n" + m.get("title", "") for m in msgs)
        for c in contains:
            r.check(c in text, f"message contains {c!r}")
        for a in absent:
            r.check(a not in text, f"message lacks {a!r}")
        return msgs

    def wait_journal(self, needle, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if needle in self.journal():
                return True
            time.sleep(0.5)
        return False


def free_port():
    """A port free on both loopbacks right now. kvakk's startup line and the
    readiness posts are what prove it got them."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s4:
            s4.bind(("127.0.0.1", 0))
            port = s4.getsockname()[1]
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
                    s6.bind(("::1", port))
                    return port
            except OSError:
                continue
    raise Failed("no port free on both loopbacks")


# ------------------------------------------------------------------ the cases


def run_local(args):
    report = Report()
    k = Local(args.bin, report)
    print(f"scratch root {k.root}, port {k.port}")
    try:
        local_cases(k, report)
    except Failed as e:
        report.check(False, str(e))
    finally:
        if k.proc is not None and k.proc.poll() is None:
            k.proc.kill()
    print(f"\nscratch root kept: {k.root}")
    if report.failures:
        print(f"\n{len(report.failures)} FAILED:")
        for f in report.failures:
            print(f"  {f}")
        return 1
    sys.stdout.flush()
    case = subprocess.run(
        ["unshare", "-Urn", "sh", "-c",
         'ip link set lo up && ip addr add "$1/32" dev lo && shift && exec "$@"',
         "session-tailnet", TAILNET_IP, sys.executable, __file__, "local-tailnet", "--bin", k.binary],
        check=False,
    )
    if case.returncode:
        return 1
    print("\nall checks passed")
    return 0


def local_cases(k, r):
    r.start("status before start")
    r.check("never started" in k.status(), "--status reports no lock file yet")

    r.start("start")
    k.start()
    line = next(l for l in k.journal().splitlines() if "listening on" in l)
    r.check(f"127.0.0.1:{k.port}" in line and f"[::1]:{k.port}" in line,
            f"startup line names both addresses with the real port: {line}")
    r.check(f", {len(k.HOSTS)} configured hosts" in line,
            "startup line labels the count of configured hosts")
    st = k.status()
    r.check("held (receiver is running)" in st, "--status reports the lock held")
    r.check(not any(h in st for h in ("lab-02", "mon")), "--status lists no host names")
    r.check(not any(t in st for t in k.tokens.values()), "--status shows no token")
    for api, name in ((k.api, "127.0.0.1"), (k.api6, "::1")):
        hb = heartbeat("qa")
        s, a, _ = k.post("/v1/heartbeat", hb, api=api)
        r.check(s == 200 and a and a.get("id") == hb["id"], f"a heartbeat is stored over {name}")
    k.fresh_messages()

    r.start("heartbeat")
    hb = heartbeat("qa")
    s, a, data = k.post("/v1/heartbeat", hb)
    k.expect_answer(s, a, 200, hb)
    r.check(a.get("health") == "ok", f"health ok (got {a.get('health')}, {a.get('problems')})")
    r.check(a.get("mail_open") == [], "mail_open is []")
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("the same heartbeat again")
    s, a2, _ = k.post("/v1/heartbeat", None, host="qa", raw=data)
    k.expect_answer(s, a2, 200, hb)
    k.expect_stored(data, 1)
    k.expect_messages(0)

    r.start("Defender detection 1116")
    tid = str(2147000000 + _record[0])
    p = events_post("qa", [event(DEFENDER, DEFENDER_P, 1116, [
        ("Threat ID", tid), ("Threat Name", "Exploit:Win32/Session.A"),
        ("Path", "file:_C:\\inetpub\\x.aspx"), ("Process Name", "C:\\w3wp.exe")], level=3)])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(1, 5, "rotating_light", contains=[
        'Threat Name "Exploit:Win32/Session.A"', r'Path "file:_C:\\inetpub\\x.aspx"',
        r'Process Name "C:\\w3wp.exe"'], absent=[tid])

    r.start("a detection and a firewall change in one post")
    tid = str(2147000000 + _record[0])
    rule = f"{{rule-{uuid.uuid4()}}}"
    p = events_post("qa", [
        event(DEFENDER, DEFENDER_P, 1116, [("Threat ID", tid), ("Threat Name", "Trojan:Win32/Grouped")], level=3),
        event(FIREWALL, FIREWALL_P, 2004, [("RuleId", rule), ("RuleName", "grouped"),
                                           ("ModifyingUser", "S-1-5-18"), ("ModifyingApplication", "x.exe")]),
    ])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 2, 0)
    k.expect_messages(1, 5, "rotating_light", contains=["Trojan:Win32/Grouped", "grouped", "warning:", "critical:"])

    def logon(user, sid, kind="10"):
        return event("Security", AUDITING_P, 4624, [
            ("TargetUserSid", sid), ("TargetUserName", user), ("TargetDomainName", "LAB"),
            ("LogonType", kind), ("IpAddress", "100.64.0.7"), ("WorkstationName", "PC1")])

    r.start("logon, type 10")
    p = events_post("qa", [logon("alice", "S-1-5-21-1-2-3-1001")])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 3, "key", contains=["TargetUserName alice", "100.64.0.7"])

    r.start("excluded logon by SID: DWM-1 as Window Manager")
    p = events_post("qa", [logon("DWM-1", "S-1-5-90-0-1", "2")])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("the same name without that SID notifies")
    p = events_post("qa", [logon("DWM-1", "S-1-5-21-1-2-3-1002", "2")])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 3, "key", contains=["TargetUserName DWM-1"])

    r.start("excluded logon by configured DOMAIN\\name")
    p = events_post("qa", [logon(k.EXCLUDED.upper(), "S-1-5-21-1-2-3-1003")])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("a staff logon on its host is stored, not notified")
    p = events_post("qa", [logon(k.STAFF, "S-1-5-21-1-2-3-1004")])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("the same staff account on another host notifies")
    p = events_post("lab-02", [logon(k.STAFF, "S-1-5-21-1-2-3-1004")])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 3, "key", contains=[f"TargetUserName {k.STAFF}"])

    r.start("Security 1102, then another with a different Threat ID folds")
    first = events_post("lab-02", [event("Security", EVENTLOG_P, 1102, [
        ("SubjectUserName", "archive"), ("Threat ID", "A")])])
    s, a, _ = k.post("/v1/events", first)
    k.expect_answer(s, a, 200, first, 1, 0)
    k.expect_messages(1, 5, "rotating_light", contains=['"archive"'])
    second = events_post("lab-02", [event("Security", EVENTLOG_P, 1102, [
        ("SubjectUserName", "archive"), ("Threat ID", "B")])])
    s, a, data = k.post("/v1/events", second)
    k.expect_answer(s, a, 200, second, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("firewall rule change with very many properties: still one short line")
    rule = f"{{rule-{uuid.uuid4()}}}"
    fields = [("RuleId", rule)] + [("LocalPorts", f"{i}-" + "9" * 250) for i in range(120)]
    fields += [("ModifyingUser", "S-1-5-18"), ("ModifyingApplication", "x.exe")]
    p = events_post("lab-02", [event(FIREWALL, FIREWALL_P, 2004, fields)])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    msgs = k.expect_messages(1, 4, "warning", contains=[f"rule {rule}", "LocalPorts repeated"],
                             absent=["[alert cut at", "999"])
    if msgs:
        r.check(len(msgs[0]["message"]) < 500, "the alert stays short")

    r.start("Defender 5007 adding an exclusion")
    n = _record[0]
    new = f"{DEFENDER_KEY}\\Exclusions\\Paths\\C:\\evil{n} = 0x0"
    p = events_post("qa", [event(DEFENDER, DEFENDER_P, 5007, [("Old Value", ""), ("New Value", new)])])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 5, "rotating_light",
                      contains=[f"Defender exclusion added: Exclusions\\Paths\\C:\\evil{n}; "
                                "check who changed it"],
                      absent=["Old Value", "New Value"])

    r.start("a post for another host with this host's token")
    p = heartbeat("lab-02")
    s, a, _ = k.post("/v1/heartbeat", p, bearer=k.tokens["qa"])
    k.expect_answer(s, a, 403)
    k.expect_messages(1, 5, "rotating_light", contains=['it posted for host "lab-02"'])

    r.start("the ntfy token on a path outside its subscription")
    s, _ = k.api.request("GET", "/v1/heartbeat", bearer=k.ntfy)
    k.expect_answer(s, None, 403)
    k.expect_messages(1, 5, "rotating_light",
                      contains=["the ntfy token was used on a path it may not use"])

    r.start("an unknown token")
    before = k.journal().count("requests without a known token")
    s, a, _ = k.post("/v1/heartbeat", heartbeat("qa"), bearer=token())
    k.expect_answer(s, a, 401)
    r.check(k.wait_journal_count("requests without a known token", before + 1, 3),
            "one journal line at once")
    for _ in range(4):
        s, _, _ = k.post("/v1/heartbeat", heartbeat("qa"), bearer=token())
    r.check(s == 401, "a burst of four more: 401")
    k.expect_messages(0)
    burst_at = time.monotonic()

    sentinel = f"SENTINEL{secrets.token_hex(4)}"
    r.start("a body that is not JSON")
    s, a, _ = k.post("/v1/events", None, host="qa", raw=f"not json {sentinel}".encode())
    k.expect_answer(s, a, 400)
    r.check(a is not None and a.get("ok") is False and isinstance(a.get("refused"), str),
            "kvakk's refusal body")
    r.check(a is not None and sentinel not in json.dumps(a), "the refusal quotes nothing from the body")

    r.start("a body that names host twice")
    raw = (f'{{"id":"{uuid.uuid4()}","host":"qa","host":"{sentinel}","sender":"x",'
           f'"sent":"{now()}","events":[]}}').encode()
    s, a, _ = k.post("/v1/events", None, host="qa", raw=raw)
    k.expect_answer(s, a, 400)
    r.check(a is not None and a.get("ok") is False and isinstance(a.get("refused"), str),
            "kvakk's refusal body")
    r.check(a is not None and sentinel not in json.dumps(a), "the refusal quotes nothing from the body")
    k.expect_messages(0)

    r.start("1117 and 1118 show Action Name and Error Description")
    for number in (1117, 1118):
        tid = str(2147000000 + _record[0])
        p = events_post("qa", [event(DEFENDER, DEFENDER_P, number, [
            ("Threat ID", tid), ("Threat Name", f"Trojan:Win32/Act{number}"),
            ("Action Name", "Quarantine"), ("Error Description", f"err{number}"),
            ("Path", "C:\\x"), ("Process Name", "C:\\y.exe")], level=3)])
        s, a, _ = k.post("/v1/events", p)
        k.expect_answer(s, a, 200, p, 1, 0)
        k.expect_messages(1, 5, "rotating_light",
                          contains=["Action Name", '"Quarantine"', "Error Description", f"err{number}"])

    r.start("5007 adding a path to Policy Manager ExcludedPaths")
    n = _record[0]
    p = events_post("qa", [event(DEFENDER, DEFENDER_P, 5007, [
        ("Old Value", f"{POLICY_KEY}\\ExcludedPaths = C:\\a"),
        ("New Value", f"{POLICY_KEY}\\ExcludedPaths = C:\\a|C:\\b{n}")])])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 5, "rotating_light", contains=[f"b{n}"])

    r.start("a firewall rule change is one short line; EdgeTraversal alone is a new alert")
    rule = f"{{rule-{uuid.uuid4()}}}"

    def fw(edge):
        return events_post("qa", [event(FIREWALL, FIREWALL_P, 2005, [
            ("RuleId", rule), ("RuleName", "edge"), ("Direction", "1"), ("LocalPorts", "443"),
            ("Action", "3"), ("Active", "1"), ("Flags", "1"),
            ("EdgeTraversal", edge), ("ModifyingUser", "S-1-5-18"), ("ModifyingApplication", "x.exe")])])

    p = fw("0")
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 4, "warning", contains=[
        "firewall rule changed, edge, left enabled, inbound, allow, ports 443, by x.exe, as S-1-5-18"],
        absent=[rule, "EdgeTraversal", '"'])
    p = fw("1")
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 4, "warning", contains=["firewall rule changed, edge"])

    r.start("a firewall rule deleted and put back as it was, then disabled, is counted only")
    rule = f"{{rule-{uuid.uuid4()}}}"
    by = [("ModifyingUser", "S-1-5-18"), ("ModifyingApplication", "x.exe")]

    def agent(number, rule_id, active):
        return event(FIREWALL, FIREWALL_P, number, [
            ("RuleId", rule_id), ("RuleName", "agent"), ("Direction", "1"), ("LocalPorts", "8443"),
            ("Action", "3"), ("Active", active), ("Flags", active), *by])

    p = events_post("qa", [agent(2097, rule, "1")])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 4, "warning", contains=["firewall rule added, agent, enabled, inbound, allow"])
    p = events_post("qa", [
        event(FIREWALL, FIREWALL_P, 2006, [("RuleId", rule), ("RuleName", "agent"), *by]),
        agent(2097, rule + "-new", "1"), agent(2099, rule + "-new", "0")])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 3, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("a SQL Server stop by a restart of the host is held, then counted")
    fields = [("param1", f"SQL Server ({uuid.uuid4()})"), ("service", "MSSQL$S")]
    p = events_post("qa", [event("Application", "MSSQL$S", 17147, []),
                           event("System", "Service Control Manager", 7036, fields)])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 2, 0)
    k.expect_stored(data)
    k.expect_messages(0)
    boot = now()
    p = events_post("qa", [event(SENDER, SENDER, 6, fields)])
    p["boot"] = boot
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("one with no word of a shutdown warns at once")
    p = events_post("qa", [event("System", "Service Control Manager", 7036, fields)])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 4, "warning", contains=["SQL Server stopped"])

    r.start("a kvakk-sender 3 report with Image twice")
    guid = str(uuid.uuid4())
    p = events_post("qa", [event(SENDER, SENDER, 3, [
        ("reason", "files"), ("ProcessGuid", f"{{{guid}}}"), ("Image", "C:\\a.exe"),
        ("Image", "C:\\b.exe"), ("User", "IIS APPPOOL\\x"), ("count", "500"), ("record", "77"),
        ("first", now(-60)), ("target", "C:\\data\\x.sorry")], level=1)])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(1, 5, "rotating_light", contains=[
        "Image repeated", r'User "IIS APPPOOL\\x"', 'record "77"', r'target "C:\\data\\x.sorry"'],
        absent=[p["id"], guid, "a.exe", "b.exe"])

    r.start("1116 with a Threat Name over 1 KiB is hashed; a second folds")
    name = f"Trojan:Win32/Long{_record[0]}." + "x" * 1100
    key = f"sha256:{hashlib.sha256(name.encode()).hexdigest()}"

    def long_one():
        return events_post("qa", [event(DEFENDER, DEFENDER_P, 1116, [("Threat Name", name)], level=3)])

    p = long_one()
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    r.check(key.encode() in k.store_bytes(), "the store holds the hashed threat key")
    k.expect_messages(1, 5, "rotating_light",
                      contains=[f'Threat Name "{name[:40]}', '"...'], absent=[key, name])
    p = long_one()
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("a short Threat Name starting sha256: is hashed too")
    name = f"sha256:short{_record[0]}"
    p = events_post("qa", [event(DEFENDER, DEFENDER_P, 1116, [("Threat Name", name)], level=3)])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    key = f"sha256:{hashlib.sha256(name.encode()).hexdigest()}"
    r.check(key.encode() in k.store_bytes(), "the store holds the hashed threat key")
    k.expect_messages(1, 5, "rotating_light", contains=[f'Threat Name "{name}"'], absent=[key])

    r.start("Sysmon 1 with Image twice takes the first")
    n = _record[0]
    p = events_post("qa", [event(SYSMON, SYSMON_P, 1, [
        ("Image", f"C:\\w\\first{n}.exe"), ("Image", f"C:\\w\\second{n}.exe"),
        ("ParentImage", "C:\\Windows\\System32\\inetsrv\\w3wp.exe"), ("User", "IIS APPPOOL\\x")])])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(1, 5, "rotating_light", contains=[
        "suspicious process started", rf'Image "C:\\w\\first{n}.exe"',
        r'ParentImage "C:\\Windows\\System32\\inetsrv\\w3wp.exe"'],
        absent=[f"second{n}.exe", "defect"])

    r.start("Sysmon 1 with a password in CommandLine")
    secret = f"example-secret-{secrets.token_hex(4)}"
    n = _record[0]
    p = events_post("qa", [event(SYSMON, SYSMON_P, 1, [
        ("Image", f"C:\\w\\sqlcmd{n}.exe"), ("ParentImage", "C:\\x\\w3wp.exe"),
        ("CommandLine", f"sqlcmd -P {secret}"), ("User", "x")])])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 5, "rotating_light", contains=["CommandLine redacted"], absent=[secret])
    r.check(secret not in k.journal(), "the secret is not in the journal")

    r.start("two 5013s that a naive threat would confuse")
    v = f"x{_record[0]}"
    for fields in ([("Value", f"{v}, changed type y")], [("Value", v), ("Changed Type", "y")]):
        p = events_post("qa", [event(DEFENDER, DEFENDER_P, 5013, fields)])
        s, a, _ = k.post("/v1/events", p)
        k.expect_answer(s, a, 200, p, 1, 0)
        k.expect_messages(1, 5, "rotating_light")

    r.start("an unrecognised event shows nothing of its content; a second folds")
    secret = f"field-secret-{secrets.token_hex(4)}"
    msg_secret = f"message-secret-{secrets.token_hex(4)}"
    source, number = f"Session{_record[0]}", 9001
    p = events_post("qa", [event("Application", source, number, [
        ("Threat ID", "1"), ("Password", secret)], message=msg_secret)])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_messages(1, 5, "rotating_light",
                      contains=["unrecognised event", f"record {_record[0]}", "2 fields", source],
                      absent=[secret, msg_secret, "Password"])
    p = events_post("qa", [event("Application", source, number, [("Threat ID", "2")])])
    s, a, data = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("rejected 1, again, then 0: warning, repeat absorbed, cleared without a count")
    s, a, _ = k.post("/v1/heartbeat", heartbeat("lab-02", rejected=1))
    k.expect_answer(s, a, 200)
    k.expect_messages(1, 4, "warning", contains=["posts in the sender's rejected folder: 1"])
    s, a, _ = k.post("/v1/heartbeat", heartbeat("lab-02", rejected=1))
    k.expect_messages(0)
    s, a, _ = k.post("/v1/heartbeat", heartbeat("lab-02"))
    k.expect_messages(1, 3, "white_check_mark", contains=[
        "cleared in current state: posts in the sender's rejected folder"],
        absent=["more observations in this window"])

    r.start("mail send-failed, check-ok, ok")
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon", defender=False, mail="send-failed"))
    r.check(a and a.get("mail_open") == ["send-failed"], f"mail_open [send-failed] (got {a and a.get('mail_open')})")
    k.expect_messages(1, 5, "rotating_light", contains=["the watcher's mail to the owner is failing"])
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon", defender=False, mail="check-ok"))
    r.check(a and a.get("mail_open") == ["send-failed"], "check-ok leaves send-failed open")
    k.expect_messages(0)
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon", defender=False, mail="ok"))
    r.check(a and a.get("mail_open") == [], "ok ends it: mail_open []")
    k.expect_messages(1, 3, "white_check_mark", contains=["cleared in current state"])

    r.start("mail maybe is a content alert")
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon", defender=False, mail="maybe"))
    k.expect_answer(s, a, 200)
    k.expect_messages(1, 5, "rotating_light", contains=["/v1/heartbeat"])

    r.start("mail ok with mail_failed check-failed: reported once, then counted, never cleared")
    for i in range(2):
        s, a, _ = k.post("/v1/heartbeat", heartbeat("mon2", defender=False, mail="ok",
                                                     mail_failed=["check-failed"]))
        r.check(a and a.get("mail_open") == [], "mail_open []")
        if i == 0:
            k.expect_messages(1, 5, "rotating_light",
                              contains=["the watcher reported a failed mail login check"])
        else:
            k.expect_messages(0)
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon2", defender=False, mail="ok"))
    k.expect_messages(0)

    r.start("mail_failed [ok] is a content alert")
    # mon2 has had no content alert yet, so its R5 bucket for this one is fresh.
    s, a, _ = k.post("/v1/heartbeat", heartbeat("mon2", defender=False, mail_failed=["ok"]))
    k.expect_answer(s, a, 200)
    k.expect_messages(1, 5, "rotating_light", contains=["/v1/heartbeat"])

    r.start("unknown-token burst: the held count is logged within about a minute")
    left = 75 - (time.monotonic() - burst_at)
    r.check(k.wait_journal("refused 4 requests without a known token", max(left, 1)),
            "a line counts the four held back")

    linux_reporter_cases(k, r)
    windows_reporter_cases(k, r)

    collection_gap_cases(k, r)

    r.start("slow connections: idle headers and a stalled body")
    slow_cases(k, r)

    r.start("restart: replay")
    restart(k, r)

    r.start("shutdown flushes held unknown-token refusals")
    # This process's throttle is fresh: the first is logged at once, the
    # other two are held until shutdown.
    for _ in range(3):
        k.post("/v1/heartbeat", heartbeat("qa"), bearer=token())
    code = k.stop()
    r.check(code == 0, f"clean exit (got {code})")
    tail = k.journal().split("shutting down")[-1]
    r.check("refused 2 requests without a known token" in tail,
            "the two held back are logged at shutdown")
    r.check("not held" in k.status(), "--status reports the lock free")


def collection_gap_cases(k, r):
    def report_gap(channel, error):
        gap = event(SENDER, SENDER, 2, [("channel", channel), ("error", error)], level=1)
        gap["record"] = 0
        post = events_post("qa", [gap])
        status, answer, data = k.post("/v1/events", post)
        k.expect_answer(status, answer, 200, post, 1, 0)
        k.expect_stored(data)
        k.expect_messages(0)

    r.start("collection gap resolved during grace")
    report_gap("Security", "brief read failure")
    beat = heartbeat("qa", read={"Security": now()})
    status, answer, data = k.post("/v1/heartbeat", beat)
    k.expect_answer(status, answer, 200, beat)
    k.expect_stored(data)
    k.expect_messages(0)

    r.start("collection gap pages after grace")
    report_gap("System", "persistent read failure")
    r.check(k.wait_journal("committed pages for pending holds: 1", 90),
            "the receiver commits a page by the deadline plus timer margin")
    k.expect_messages(1, 5, "rotating_light",
                      contains=["collection gap", "System", "not read again within",
                                "persistent read failure"],
                      absent=["brief read failure"])

    r.start("collection gap recovery after a page")
    beat = heartbeat("qa", read={"System": now()})
    status, answer, data = k.post("/v1/heartbeat", beat)
    k.expect_answer(status, answer, 200, beat)
    k.expect_stored(data)
    k.expect_messages(1, 3, "white_check_mark", contains=["System", "readable again"])


TAILNET_IP = "100.64.0.1"


class SessionWhoIs(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = urllib.parse.urlsplit(self.path)
        peer = urllib.parse.parse_qs(path.query).get("addr", [""])[0]
        if path.path != "/localapi/v0/whois" or peer.rpartition(":")[0] != TAILNET_IP:
            self.send_error(404)
            return
        body = dumps({"Node": {"StableID": "session-node", "Name": "tail-lab.example.invalid.",
                               "Addresses": [f"{TAILNET_IP}/32"], "Tags": ["tag:session"]}})
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


def run_local_tailnet(args):
    r = Report()
    r.start("tailnet listener authenticates and enrolls a synthetic peer")
    k = Local(args.bin, r, tailnet=True)
    with socketserver.UnixStreamServer(os.path.join(k.root, "whois.sock"), SessionWhoIs) as whois:
        worker = threading.Thread(target=whois.serve_forever)
        worker.start()
        try:
            k.start()
            if not k.wait_journal("tailnet listener on", 10):
                raise Failed(f"tailnet listener did not bind; see {k.log_path}")
            api = Endpoint(f"http://{TAILNET_IP}:{k.port}")
            beat = heartbeat("tail-lab", defender=False)
            data = dumps(beat)
            status, answer = api.request("POST", "/v1/heartbeat", body=data)
            k.expect_answer(status, json.loads(answer), 200, beat)
            k.expect_stored(data)
            k.expect_messages(1, contains=["tail-lab", "new host on the tailnet", "session-node"])
            status, answer = api.request("POST", "/v1/heartbeat", body=data)
            k.expect_answer(status, json.loads(answer), 200, beat)
            k.expect_stored(data)
            k.expect_messages(0)
        except (Failed, OSError, ValueError) as e:
            r.check(False, str(e))
        finally:
            try:
                if k.proc is not None and k.proc.poll() is None:
                    r.check(k.stop() == 0, "clean receiver exit")
            finally:
                whois.shutdown()
                worker.join()
    print(f"tailnet scratch root kept: {k.root}")
    return int(bool(r.failures))


def run_claims(args):
    """The namespace, and in it run_claims_shell."""
    return subprocess.run(
        ["unshare", "-Urn", "sh", "-c",
         'ip link set lo up && ip addr add "$1/32" dev lo && shift && exec "$@"',
         "session-claims", TAILNET_IP, sys.executable, __file__, "claims-shell",
         "--bin", args.bin, "--alerts", str(args.alerts)],
        check=False,
    ).returncode


def run_claims_shell(args):
    k = Local(args.bin, Report(), tailnet="claims")
    home = os.path.join(k.root, "home")
    os.mkdir(home)
    with socketserver.UnixStreamServer(os.path.join(k.root, "whois.sock"), SessionWhoIs) as whois:
        worker = threading.Thread(target=whois.serve_forever)
        worker.start()
        try:
            k.start()
            if not k.wait_journal("tailnet listener on", 10):
                raise Failed(f"tailnet listener did not bind; see {k.log_path}")
            for n in range(args.alerts):
                k.post("/v1/events", events_post(("qa", "lab-02")[n % 2], [
                    event(DEFENDER, DEFENDER_P, 1116, [
                        ("Threat Name", f"Trojan:Win32/Session.{n}"),
                        ("Path", f"file:_C:\\Users\\alice\\Downloads\\{n}.exe")], level=3)]))
            env = k.env()
            env.update(HOME=home, KVAKK_TO=f"http://{TAILNET_IP}:{k.port}", PS1="ops$ ",
                       PATH=os.path.dirname(k.binary) + os.pathsep + env.get("PATH", ""),
                       USER=os.environ.get("USER", ""), TERM=os.environ.get("TERM", "dumb"))
            print("kvakk is running; try kvakk open. Leave with exit.", flush=True)
            subprocess.run(["sh"], cwd=k.root, env=env, check=False)
        finally:
            try:
                if k.proc is not None and k.proc.poll() is None:
                    k.stop()
            finally:
                whois.shutdown()
                worker.join()
    print(f"scratch root kept: {k.root}")
    return 0


REPORTER = os.path.join(ROOT, "reporters", "linux", "kvakk_linux.py")


def linux_reporter_cases(k, r):
    """The Linux reporter's own hooks, run as zed, smartd and the timer run
    them, against this kvakk. A fake zpool stands in for ZFS."""
    state = os.path.join(k.root, "linux-reporter")
    zpool_out = os.path.join(k.root, "zpool-out")
    zpool = os.path.join(k.root, "zpool.py")
    with open(zpool, "w") as f:
        f.write(f"import sys\nsys.stdout.write(open({zpool_out!r}).read())\n")
    config = os.path.join(k.root, "linux.toml")
    with open(config, "w") as f:
        f.write(f'url = "http://127.0.0.1:{k.port}"\nhost = "lnx"\n'
                f'token = "{k.tokens["lnx"]}"\nstate = "{state}"\n'
                f'zpool = ["{sys.executable}", "{zpool}"]\n')

    def run(mode, **env):
        e = {"PATH": os.environ.get("PATH", ""), "KVAKK_LINUX_CONFIG": config}
        e.update(env)
        return subprocess.run([sys.executable, REPORTER, mode], env=e, stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=120, check=False)

    def pools(text):
        with open(zpool_out, "w") as f:
            f.write(text)

    def queue_empty():
        q = os.path.join(state, "queue")
        return not [n for n in os.listdir(q) if not n.startswith(".")]

    zed = {"ZEVENT_EID": "1", "ZEVENT_TIME_SECS": str(int(time.time())), "ZEVENT_TIME_NSECS": "0",
           "ZEVENT_POOL": "tank", "ZEVENT_POOL_GUID": "0x5EEDF00D"}

    r.start("linux reporter: a healthy heartbeat is stored and pages nothing")
    pools("tank\t1111\tONLINE\t40\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, f"heartbeat run acknowledged (stderr {p.stderr.strip()!r})")
    r.check(b'"host":"lnx"' in k.store_bytes() and b'"pools":[{"name":"tank"' in k.store_bytes(),
            "the store holds the heartbeat with its pools")
    k.expect_messages(0)

    r.start("linux reporter: zed statechange to DEGRADED pages at critical")
    p = run("zed", **zed, ZEVENT_CLASS="resource.fs.zfs.statechange",
            ZEVENT_VDEV_PATH="/dev/disk/by-id/test-disk-1", ZEVENT_VDEV_STATE_STR="DEGRADED")
    r.check(p.returncode == 0 and queue_empty(), f"posted and dequeued ({p.stderr.strip()!r})")
    k.expect_messages(1, 5, "rotating_light", contains=["tank", "test-disk-1", "DEGRADED"])

    r.start("linux reporter: the same zed event again is a repeat")
    p = run("zed", **zed, ZEVENT_CLASS="resource.fs.zfs.statechange",
            ZEVENT_VDEV_PATH="/dev/disk/by-id/test-disk-1", ZEVENT_VDEV_STATE_STR="DEGRADED")
    r.check(p.returncode == 0 and queue_empty(), "posted and dequeued")
    k.expect_messages(0)

    r.start("linux reporter: scrub_finish counts, an unlisted class is never sent")
    before = len(k.store_bytes())
    p = run("zed", **dict(zed, ZEVENT_EID="2"), ZEVENT_CLASS="sysevent.fs.zfs.scrub_finish")
    r.check(p.returncode == 0 and queue_empty(), "scrub_finish posted and dequeued")
    k.expect_messages(0)
    mid = len(k.store_bytes())
    r.check(mid > before, "scrub_finish is stored")
    run("zed", **dict(zed, ZEVENT_EID="3"), ZEVENT_CLASS="sysevent.fs.zfs.history_event")
    r.check(len(k.store_bytes()) == mid, "history_event is not posted")
    k.expect_messages(0)

    r.start("linux reporter: smartd Health pages at critical")
    p = run("smartd", SMARTD_DEVICE="/dev/sdz", SMARTD_FAILTYPE="Health",
            SMARTD_MESSAGE="Device: /dev/sdz, FAILED SMART self-check. BACK UP DATA NOW!")
    r.check(p.returncode == 0 and queue_empty(), "posted and dequeued")
    k.expect_messages(1, 5, "rotating_light", contains=["/dev/sdz", "FAILED SMART self-check"])

    r.start("linux reporter: a pool at 85 percent warns from the heartbeat")
    pools("tank\t1111\tONLINE\t85\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    k.expect_messages(1, 4, "warning", contains=["tank"])

    r.start("linux reporter: the pool DEGRADED pages at critical")
    pools("tank\t1111\tDEGRADED\t85\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    k.expect_messages(1, 5, "rotating_light", contains=["tank"])

    r.start("linux reporter: ONLINE and below warning clears both")
    pools("tank\t1111\tONLINE\t40\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    msgs = k.expect_messages(1, 3, "white_check_mark", contains=["tank"])
    r.check(msgs and msgs[0]["message"].count("tank") >= 2, "both rules reported cleared")

    r.start("linux reporter: a pool that cannot be opened pages at critical")
    pools("tank\t1111\tFAULTED\t-\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    k.expect_messages(1, 5, "rotating_light", contains=["tank", "FAULTED", "no fill reading"])

    r.start("linux reporter: a listing that fails pages at critical")
    os.rename(zpool, zpool + ".gone")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    k.expect_messages(1, 5, "rotating_light", contains=["not every ZFS pool could be read"])

    r.start("linux reporter: a whole listing clears all of it")
    os.rename(zpool + ".gone", zpool)
    pools("tank\t1111\tONLINE\t40\n")
    p = run("heartbeat")
    r.check(p.returncode == 0, "heartbeat run acknowledged")
    k.expect_messages(1, 3, "white_check_mark", contains=["tank", "not every ZFS pool"])

    r.start("linux reporter: a post queued while kvakk was unreachable is sent by the next run")
    wrong = os.path.join(k.root, "linux-wrong.toml")
    with open(config) as f, open(wrong, "w") as g:
        g.write(f.read().replace(f":{k.port}\"", f":{free_port()}\""))
    e = {"PATH": os.environ.get("PATH", ""), "KVAKK_LINUX_CONFIG": wrong,
         "SMARTD_DEVICE": "/dev/sdy", "SMARTD_FAILTYPE": "Temperature", "SMARTD_MESSAGE": "hot"}
    subprocess.run([sys.executable, REPORTER, "smartd"], env=e, stdin=subprocess.DEVNULL,
                   capture_output=True, timeout=120, check=False)
    r.check(not queue_empty(), "the post stays queued")
    p = run("heartbeat")
    r.check(p.returncode == 0 and queue_empty(), "the heartbeat run drains it")
    # A queue that grew between two heartbeats is no alert of its own.
    k.expect_messages(1, 4, "warning", contains=["/dev/sdy"])


WINDOWS = os.path.join(ROOT, "reporters", "windows")
PWSH = "/opt/microsoft/powershell/7/pwsh"


def windows_reporter_cases(k, r):
    """The Windows sender itself, run as its scheduled task runs it, under
    the installed pwsh, against this kvakk. Its version is not checked
    here; the windows-senders gate refuses one outside the accepted lines. Only Get-WinEvent and
    Get-CimInstance are stood in for (reporters/windows/stub), with raw
    event XML and CIM-shaped Defender state."""
    data = os.path.join(k.root, "win-programdata")
    state = os.path.join(data, "kvakk")
    stub = os.path.join(k.root, "win-stub")
    files = os.path.join(k.root, "win-programfiles")
    for d in (state, stub, os.path.join(files, "Tailscale")):
        os.makedirs(d)
    with open(os.path.join(state, "config.json"), "w") as f:
        json.dump({"url": f"http://127.0.0.1:{k.port}/v1/", "host": "win",
                   "channels": {"Security": [1102, 4624, 4719, 4778]}}, f)
    with open(os.path.join(state, "token"), "w") as f:
        f.write(k.tokens["win"])
    with open(os.path.join(files, "Tailscale", "tailscale.exe"), "w") as f:
        f.write("#!/bin/sh\necho 1.80.3\n")
    os.chmod(os.path.join(files, "Tailscale", "tailscale.exe"), 0o755)
    ns = "http://schemas.microsoft.com/win/2004/08/events/event"

    base = now()[:19]

    def xml(record, number, fields):
        # One time per record, as a real log keeps it: the continuity check
        # compares it run to run.
        stamp = f"{base}.{record:07d}Z"
        data_xml = "".join(f'<Data Name="{n}">{v}</Data>' for n, v in fields)
        return {"xml": f'<Event xmlns="{ns}"><System><Provider Name="{EVENTLOG_P}"/>'
                       f"<EventID>{number}</EventID><Level>4</Level>"
                       f'<TimeCreated SystemTime="{stamp}"/><EventRecordID>{record}</EventRecordID>'
                       f"<Channel>Security</Channel><Computer>WIN-TEST</Computer></System>"
                       f"<EventData>{data_xml}</EventData></Event>"}

    def scenario(records, realtime=True):
        with open(os.path.join(stub, "scenario.json"), "w") as f:
            json.dump({"channels": {"Security": {"records": records}}, "holds": [],
                       "defender": {"status": {"RealTimeProtectionEnabled": realtime,
                                               "BehaviorMonitorEnabled": True, "IsTamperProtected": True,
                                               "AntivirusSignatureLastUpdated": now()},
                                    "threats": []}}, f)

    def run(mode):
        env = {"PATH": os.environ.get("PATH", ""), "HOME": k.root, "ProgramData": data,
               "ProgramFiles": files, "KVAKK_STUB": stub, "POWERSHELL_TELEMETRY_OPTOUT": "1",
               "PSModulePath": os.path.join(WINDOWS, "stub") + os.pathsep
               + os.path.join(os.path.dirname(PWSH), "Modules")}
        return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File",
                               os.path.join(WINDOWS, "kvakk-sender.ps1"), "-Mode", mode],
                              cwd=state, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, timeout=300, check=False)

    def queue_empty():
        return not [n for n in os.listdir(os.path.join(state, "queue")) if n.endswith(".json")]

    r.start("windows sender: a healthy heartbeat with versions is stored and pages nothing")
    scenario([xml(1, 4719, [("SubjectUserName", "admin")])])
    p = run("periodic")
    r.check(p.returncode == 0 and queue_empty(), f"heartbeat acknowledged ({p.stderr.strip()!r})")
    store = k.store_bytes()
    r.check(b'"host":"win"' in store and b'"reporter":{"name":"kvakk-sender"' in store
            and b'"tailscale":"1.80.3"' in store, "the store holds the heartbeat with its versions")
    k.expect_messages(0)

    r.start("windows sender: an event run sends a Security 1102 and kvakk pages")
    scenario([xml(1, 4719, [("SubjectUserName", "admin")]),
              xml(2, 1102, [("SubjectUserName", "intruder"), ("SubjectDomainName", "LAB")])])
    p = run("events")
    r.check(p.returncode == 0 and queue_empty(), f"posted and dequeued ({p.stderr.strip()!r})")
    k.expect_messages(1, 5, "rotating_light", contains=["intruder"])

    r.start("windows sender: real-time protection off in the heartbeat pages")
    scenario([xml(1, 4719, []), xml(2, 1102, [])], realtime=False)
    p = run("periodic")
    r.check(p.returncode == 0 and queue_empty(), "heartbeat acknowledged")
    k.expect_messages(1, 5, "rotating_light")
    scenario([xml(1, 4719, []), xml(2, 1102, [])])
    p = run("periodic")
    r.check(p.returncode == 0, "heartbeat acknowledged")
    k.expect_messages(1, 3, "white_check_mark")


def _wait_count(self, needle, count, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if self.journal().count(needle) >= count:
            return True
        time.sleep(0.2)
    return False


Local.wait_journal_count = _wait_count


def slow_cases(k, r):
    idle = socket.create_connection(("127.0.0.1", k.port))
    stalled = socket.create_connection(("127.0.0.1", k.port))
    head = (f"POST /v1/heartbeat HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {k.tokens['qa']}\r\n"
            "Content-Type: application/json\r\nContent-Length: 200\r\n\r\n{\"id\":")
    t0 = time.monotonic()
    stalled.sendall(head.encode())
    closed = {}
    for s in (idle, stalled):
        s.settimeout(0.2)
    while len(closed) < 2 and time.monotonic() - t0 < 60:
        for name, s in (("idle", idle), ("stalled", stalled)):
            if name in closed:
                continue
            try:
                data = s.recv(4096)
                if not data:
                    closed[name] = (time.monotonic() - t0, b"")
                elif name == "stalled":
                    closed[name] = (time.monotonic() - t0, data)
            except socket.timeout:
                pass
            except OSError:
                closed[name] = (time.monotonic() - t0, b"")
    idle.close()
    stalled.close()
    t, data = closed.get("idle", (None, b""))
    r.check(t is not None and 28 <= t <= 40, f"the idle connection drops at about 30 s (at {t})")
    t, data = closed.get("stalled", (None, b""))
    r.check(t is not None and 13 <= t <= 22 and not data,
            f"the stalled body drops at about 15 s without an answer (at {t}, {data[:40]!r})")
    deadline = time.monotonic() + 70
    headers = bodies = 0
    while time.monotonic() < deadline:
        headers = bodies = 0
        for line in k.journal().splitlines():
            if "HTTP failures on the public listener" in line:
                parts = line.split("since the last report:")[1]
                headers += int(parts.split(" header timeouts")[0].strip().split()[-1])
                bodies += int(parts.split(" body timeouts")[0].split(",")[-1].strip())
        if headers >= 1 and bodies >= 1:
            break
        time.sleep(1)
    r.check(headers >= 1 and bodies >= 1,
            f"the journal counts a header timeout and a body timeout (got {headers}, {bodies})")
    hb = heartbeat("qa")
    s, a, _ = k.post("/v1/heartbeat", hb)
    # No phone is connected here, so by now a priority 5 message has waited
    # too long for one, which kvakk says. Nothing else may be wrong.
    k.expect_answer(s, a, 200, hb)
    told = (a or {}).get("problems", [])
    problems = [p for p in told if "priority 5 message" not in p]
    r.check(not problems, f"a fresh heartbeat finds no other problem (got {problems})")
    want = "degraded" if told else "ok"
    r.check((a or {}).get("health") == want, f"health {want} (got {(a or {}).get('health')})")
    k.fresh_messages()


def restart(k, r):
    before = [m["id"] for m in k.poll()]
    last = before[-1]
    code = k.stop()
    r.check(code == 0, f"clean exit (got {code})")
    r.check("not held" in k.status(), "--status reports the lock free between runs")
    k.start()
    hb = heartbeat("qa")
    s, a, _ = k.post("/v1/heartbeat", hb)
    r.check(s == 200, "serving again")
    after = [m["id"] for m in k.poll()]
    r.check(after[: len(before)] == before, "since=all replays the same ids in the same order")
    from_last = [m["id"] for m in k.poll(last)]
    r.check(from_last == before, "since=<last id> replays the whole short history, last id included")
    tid = str(2147000000 + _record[0])
    p = events_post("qa", [event(DEFENDER, DEFENDER_P, 1116, [("Threat ID", tid)], level=3)])
    s, a, _ = k.post("/v1/events", p)
    k.expect_answer(s, a, 200, p, 1, 0)
    again = [m["id"] for m in k.poll(last)]
    new = [i for i in again if i not in before]
    r.check(len(new) == 1 and again[-1] == new[0], "the one new alert follows, once")
    k.seen = k.poll()


# ---------------------------------------------------------------------- remote


def read_token(path):
    with open(path) as f:
        return f.read().strip()


def run_remote(args):
    report = Report()
    api = Endpoint(args.url)
    host_token = read_token(args.token_file)
    report.start("heartbeat over HTTPS")
    hb = heartbeat(args.host, defender=not args.no_defender)
    s, body = api.request("POST", "/v1/heartbeat", body=dumps(hb), bearer=host_token)
    a = json.loads(body) if s == 200 else {}
    report.check(s == 200 and a.get("id") == hb["id"], f"200 echoing the id (got {s})")
    report.check(a.get("health") == "ok", f"health {a.get('health')} {a.get('problems')}")

    probes = [
        ("GET", "/", None, 401),
        ("GET", "/v1/heartbeat", None, 401),
        ("POST", "/v1/events", None, 401),
        ("GET", "/alerts/json?poll=1", None, 401),
        ("GET", "/v1/health", None, 401),
    ]
    if args.alerting:
        probes += [
            ("POST", "/v1/nope", "host", 403),
            ("GET", "/v1/heartbeat", "host", 403),
            ("GET", "/alerts/json?poll=1", "host", 403),
        ]
    ntfy = read_token(args.ntfy_token_file) if args.ntfy_token_file else None
    if ntfy:
        probes += [("GET", "/alerts/auth", "ntfy", 200), ("GET", "/alerts/json?poll=1", "ntfy", 200)]
        if args.alerting:
            probes.append(("GET", "/v1/heartbeat", "ntfy", 403))
    report.start("probes")
    for method, path, who, want in probes:
        bearer = {"host": host_token, "ntfy": ntfy}.get(who) if who else None
        s, _ = api.request(method, path, bearer=bearer)
        report.check(s == want, f"{method} {path} as {who or 'nobody'}: {want} (got {s})")
    if not ntfy:
        print("  skipped: the ntfy token's paths (no --ntfy-token-file)")
    if not args.alerting:
        print("  skipped: forbidden-path 403 probes, which alert (no --alerting)")
    if report.failures:
        print(f"\n{len(report.failures)} FAILED")
        return 1
    print("\nall checks passed")
    return 0


def run_beat(args):
    api = Endpoint(args.url)
    bearer = read_token(args.token_file)
    while True:
        hb = heartbeat(args.host, defender=not args.no_defender)
        try:
            s, body = api.request("POST", "/v1/heartbeat", body=dumps(hb), bearer=bearer)
            print(f"{now()} {s} {body.decode(errors='replace')}", flush=True)
        except OSError as e:
            print(f"{now()} failed: {e}", flush=True)
        if not args.every:
            return 0
        time.sleep(args.every)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    lo = sub.add_parser("local")
    lo.add_argument("--bin", default=os.path.join(ROOT, "target", "debug", "kvakk"))
    tailnet = sub.add_parser("local-tailnet")
    tailnet.add_argument("--bin", required=True)
    for name in ("claims", "claims-shell"):
        cl = sub.add_parser(name)
        cl.add_argument("--bin", default=os.path.join(ROOT, "target", "debug", "kvakk"))
        cl.add_argument("--alerts", type=int, default=3)
    re_ = sub.add_parser("remote")
    re_.add_argument("--url", required=True)
    re_.add_argument("--host", required=True)
    re_.add_argument("--token-file", required=True)
    re_.add_argument("--ntfy-token-file")
    re_.add_argument("--no-defender", action="store_true")
    re_.add_argument("--alerting", action="store_true")
    be = sub.add_parser("beat")
    be.add_argument("--url", required=True)
    be.add_argument("--host", required=True)
    be.add_argument("--token-file", required=True)
    be.add_argument("--every", type=int, default=0)
    be.add_argument("--no-defender", action="store_true")
    args = ap.parse_args()
    return {"local": run_local, "local-tailnet": run_local_tailnet,
            "claims": run_claims, "claims-shell": run_claims_shell,
            "remote": run_remote, "beat": run_beat}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
