#!/usr/bin/env python3
"""Tests of the Windows reporters against a test receiver: the PowerShell
reference sender (kvakk-sender.ps1) by default, the compiled sender
(sender/, the kvakk-sender package) with --exe. Every case of the sender's
behaviour runs against both; the two must agree.

The PowerShell sender runs as the scheduled task runs it, `pwsh -NoProfile
-NonInteractive -File kvakk-sender.ps1 -Mode <mode>`, in a fresh process per
run, under the installed pwsh at PWSH. Only the Windows-only commands
are stood in for: stub/KvakkStub, put on PSModulePath, answers Get-WinEvent
with raw event XML and Get-CimInstance with CIM-shaped Defender objects, in
the run and in its Defender child pwsh alike. HTTP, JSON, the queue, the
state file and the locks are the sender's own. scripts/session.py local
runs the same script against kvakk itself. Off Windows KVAKK_STUB_AGED
adds 260 seconds to the age both senders use to cap the run budget.

With --exe the script runs the compiled sender that `brokkr check` built
(SENDER_EXE) as `kvakk-sender <mode>`; it builds nothing itself. Off Windows it answers
the event log and Defender's WMI classes from the same scenario files as
the stub module (`sender/src/stand_in.rs`), so the same cases drive it. The
cases about files rather than behaviour (the PowerShell version line, the
trigger query) run only in the PowerShell pass.

Cases run concurrently (Concurrent), since nearly all their time is waiting:
for a process to start, or for a bound the senders really wait out. A case
therefore shares nothing with another: each has its own scratch folder,
receiver port and environment, writes no file outside them, and changes
nothing of this process. A case that waits out a long bound says so with
@waits and starts first, so the longest such wait, not their sum, is the
least the suite can take.

Beside the cases of the PowerShell pass, test/preflight.ps1 checks four
things, and the pass fails if any does not hold, whatever the cases say; the
--exe pass needs only the strace check. pwsh at PWSH must
be a release of a line that powershell-lines.psd1 accepts. PSScriptAnalyzer
must be exactly ANALYZER_VERSION. Every PowerShell file must parse and pass
the analyzer with PSScriptAnalyzerSettings.psd1. strace must be able to kill
a process at an unlink, for the split-kill case. A missing tool fails, never
skips. The servers run the oldest accepted line, and a pass on a newer one
says nothing about what that line lacks. The windows-compat script check
(test/compat.ps1) covers what of that shows in the source. Scratch files
live under .test-scratch/ at the repository root. Prints "windows reporter
tests ok" (with --exe "windows sender tests ok") as its last line when
everything passed. --both runs the two passes at the same time and prints
"windows reporter and sender tests ok" if both passed.
"""

import concurrent.futures
import datetime
import http.server
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SENDER = os.path.join(HERE, "kvakk-sender.ps1")
STUB = os.path.join(HERE, "stub")
PREFLIGHT = os.path.join(HERE, "test", "preflight.ps1")
SUBSCRIPTION = os.path.join(HERE, "test", "subscription.ps1")
TAILSCALE = os.path.join(HERE, "test", "tailscale")
PWSH = "/opt/microsoft/powershell/7/pwsh"
ANALYZER_VERSION = "1.25.0"
TOKEN = "cd" * 32
PS_VERSION = "3.23.0"
EXE = "--exe" in sys.argv[1:]
ABSENT = object()        # a config.json key left out


def exe_version():
    """The compiled sender's version, from its Cargo.toml."""
    import tomllib
    with open(os.path.join(ROOT, "sender", "Cargo.toml"), "rb") as f:
        return tomllib.load(f)["package"]["version"]


REPORTER_VERSION = exe_version() if EXE else PS_VERSION
# brokkr names the directory to the tests it runs, not to a script check.
BIN_DIR = os.environ.get("BROKKR_TEST_BIN_DIR") or os.path.join(
    ROOT, os.environ.get("CARGO_TARGET_DIR") or "target", ".brokkr-build", "target", "debug")
SENDER_EXE = os.path.join(BIN_DIR, "kvakk-sender")


def sender_cmd(mode):
    """The command line a scheduled task runs, for this pass's sender."""
    if EXE:
        return [SENDER_EXE, mode]
    return [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", mode]


STRACE = "strace"
KILLED = (-9, 128 + 9)    # strace dies by its tracee's SIGKILL, or exits with it

DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
SYSMON = "Microsoft-Windows-Sysmon/Operational"
FIREWALL = "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall"
PROVIDERS = {
    "Security": "Microsoft-Windows-Security-Auditing",
    "System": "Service Control Manager",
    DEFENDER: "Microsoft-Windows-Windows Defender",
    SYSMON: "Microsoft-Windows-Sysmon",
    FIREWALL: "Microsoft-Windows-Windows Firewall With Advanced Security",
}
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def waits(seconds):
    """Marks a case that waits out about this long in real time, whatever
    the machine's speed: the longest start first."""
    def mark(case):
        case.waits = seconds
        return case
    return mark


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def rtime(record, shift=0):
    t = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(seconds=record + shift)
    return t.strftime("%Y-%m-%dT%H:%M:%S") + ".1234567Z"


def event(channel, record, number, fields=(), provider=None, binary=None, shift=0):
    data = "".join(f'<Data Name="{esc(n)}">{esc(v)}</Data>' for n, v in fields)
    if binary is not None:
        data += f"<Binary>{binary}</Binary>"
    xml = (f'<Event xmlns="{NS}"><System><Provider Name="{esc(provider or PROVIDERS.get(channel, "x"))}"/>'
           f"<EventID>{number}</EventID><Level>4</Level>"
           f'<TimeCreated SystemTime="{rtime(record, shift)}"/><EventRecordID>{record}</EventRecordID>'
           f"<Channel>{esc(channel)}</Channel><Computer>WIN-TEST</Computer></System>"
           f"<EventData>{data}</EventData></Event>")
    return {"xml": xml}


def utf16hex(s):
    return (s.encode("utf-16-le") + b"\0\0").hex().upper()


def stored(endpoint, post_id):
    body = {"ok": True, "id": post_id}
    if endpoint == "heartbeat":
        body.update(health="ok", problems=[], mail_open=[])
    else:
        body.update(new=1, known=0)
    return 200, json.dumps(body).encode()


def refused(status):
    return status, b'{"ok":false,"refused":"not readable"}'


class Receiver:
    """Answers each request with `answer(endpoint, body)`: (status, bytes),
    (status, bytes, content_length), ("chunked", status, bytes, complete),
    "drop" (close with no answer) or "stall" (headers, then nothing until
    the receiver closes: only the sender's own bound ends it)."""

    def __init__(self):
        self.requests = []
        self.tunnels = []
        self.answer = lambda endpoint, body: stored(endpoint, body["id"])
        self.lock = threading.Lock()
        self.closed = threading.Event()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_CONNECT(self):
                with outer.lock:
                    outer.tunnels.append((self.path, self.headers.get("Authorization")))
                self.send_error(502)

            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                endpoint = self.path.removeprefix("/v1/")
                with outer.lock:
                    outer.requests.append((endpoint, data, self.headers.get("Authorization")))
                try:
                    body = json.loads(data)
                except json.JSONDecodeError:
                    a = refused(400)
                else:
                    a = outer.answer(endpoint, body)
                if a == "drop":
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.close_connection = True
                    return
                if isinstance(a, tuple) and a[0] == "chunked":
                    # HTTP/1.1 chunked framing: the answer in one chunk,
                    # then the closing zero chunk only if `complete`.
                    _, status, answer, complete = a
                    self.protocol_version = "HTTP/1.1"
                    self.send_response(status)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"%x\r\n" % len(answer) + answer + b"\r\n")
                    if complete:
                        self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                    self.connection.shutdown(socket.SHUT_RDWR)
                    self.close_connection = True
                    return
                if a == "stall":
                    self.send_response(200)
                    self.send_header("Content-Length", "100")
                    self.end_headers()
                    self.wfile.flush()
                    outer.closed.wait()
                    self.close_connection = True
                    return
                status, answer, *length = a
                self.send_response(status)
                self.send_header("Content-Length", str(length[0] if length else len(answer)))
                self.end_headers()
                try:
                    self.wfile.write(answer)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                self.close_connection = True

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.port = self.server.server_address[1]
        # shutdown() waits for the next poll, 0.5 s apart by default.
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.closed.set()
        self.server.shutdown()
        self.server.server_close()

    def bodies(self, endpoint=None):
        with self.lock:
            return [json.loads(d) for e, d, _ in self.requests if endpoint in (None, e)]

    def events(self):
        return [e for b in self.bodies("events") for e in b["events"]]


DEFENDER_OK = {
    "status": {"RealTimeProtectionEnabled": True, "BehaviorMonitorEnabled": True,
               "IsTamperProtected": True, "AntivirusSignatureLastUpdated": "2025-01-01T06:00:00Z"},
    "threats": [{"ThreatID": 1, "IsActive": False}, {"ThreatID": 2, "IsActive": True}],
}


class Base(unittest.TestCase):
    channels = {"Security": [1102, 4624, 4719, 4778]}

    def setUp(self):
        self.root = os.path.join(ROOT, ".test-scratch", f"windows-reporter-{uuid.uuid4().hex}")
        self.state = os.path.join(self.root, "programdata", "kvakk")
        self.stub = os.path.join(self.root, "stub")
        self.files = os.path.join(self.root, "programfiles")
        for d in (self.state, self.stub, os.path.join(self.files, "Tailscale")):
            os.makedirs(d)
        self.started = []
        self.rx = Receiver()
        self.config()
        with open(os.path.join(self.state, "token"), "w") as f:
            f.write(TOKEN + "\r\n")
        self.scenario = {"channels": {ch: {"records": []} for ch in self.channels},
                         "defender": json.loads(json.dumps(DEFENDER_OK)), "holds": []}
        self.save()
        self.tailscale("1.80.3\n  tailscale commit: x\n")

    def tearDown(self):
        # A failed case can leave a run held or waiting: it must not outlive
        # the case.
        for p in self.started:
            if p.poll() is None:
                p.kill()
            p.wait()
        self.rx.close()
        shutil.rmtree(self.root)

    def config(self, **extra):
        """config.json, with a 1 second Defender retry (kvakk#40) unless
        `extra` says otherwise, so a Defender error costs a case little. A key
        that is ABSENT is left out."""
        cfg = {"url": f"http://127.0.0.1:{self.rx.port}/v1/", "host": "server-01",
               "channels": self.channels, "defender_retry_seconds": 1}
        cfg.update(extra)
        cfg = {k: v for k, v in cfg.items() if v is not ABSENT}
        with open(os.path.join(self.state, "config.json"), "w") as f:
            json.dump(cfg, f)

    def save(self):
        path = os.path.join(self.stub, "scenario.json")
        with open(path + ".new", "w") as f:
            json.dump(self.scenario, f)
        os.replace(path + ".new", path)

    def records(self, channel, recs):
        self.scenario["channels"][channel] = {"records": recs}
        self.save()

    def tailscale(self, output, status=None):
        """The stand-in CLI (test/tailscale): `version` prints `output`,
        `status` prints `status` (exit 1 when None); not installed when
        `output` is None."""
        path = os.path.join(self.files, "Tailscale", "tailscale.exe")
        if os.path.lexists(path):
            os.remove(path)
        if output is None:
            return
        with open(path + ".out", "w") as f:
            f.write(output)
        if status is not None:
            with open(path + ".status", "w") as f:
                f.write(status)
        elif os.path.exists(path + ".status"):
            os.remove(path + ".status")
        os.symlink(TAILSCALE, path)

    def tailnet_name(self, dns_name):
        self.tailscale("1.80.3\n", status=json.dumps({"Self": {"DNSName": dns_name}}))

    def env(self):
        return {"PATH": os.environ.get("PATH", ""), "HOME": self.root,
                "ProgramData": os.path.join(self.root, "programdata"), "ProgramFiles": self.files,
                "PSModulePath": STUB + os.pathsep + os.path.join(os.path.dirname(PWSH), "Modules"),
                "KVAKK_STUB": self.stub, "POWERSHELL_TELEMETRY_OPTOUT": "1",
                "POWERSHELL_UPDATECHECK": "Off", "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}

    def use_proxy(self):
        proxy = Receiver()
        self.addCleanup(proxy.close)
        env = self.env()
        for name in ("http_proxy", "https_proxy", "all_proxy"):
            env[name] = env[name.upper()] = f"http://127.0.0.1:{proxy.port}"
        self.env = lambda: env
        return proxy

    def start(self, mode="periodic", out=subprocess.DEVNULL, cmd=None):
        """A run left going, of this pass's sender or by `cmd`; its failures
        show in sender.log."""
        p = subprocess.Popen(cmd or sender_cmd(mode),
                             env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                             stdout=out, stderr=out, text=True)
        self.started.append(p)
        return p

    def run_sender(self, mode="periodic", code=0):
        p = self.start(mode, subprocess.PIPE)
        out, err = p.communicate(timeout=180)
        self.assertEqual(p.returncode, code, f"stdout {out!r} stderr {err!r} log {self.log()!r}")
        return p

    def log(self):
        try:
            with open(os.path.join(self.state, "sender.log")) as f:
                return f.read()
        except FileNotFoundError:
            return ""

    def calls(self):
        try:
            with open(os.path.join(self.stub, "calls.log")) as f:
                return [json.loads(x) for x in f if x.strip()]
        except FileNotFoundError:
            return []

    def wait_held(self, kind, nth, timeout=60):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(n.startswith(f"held-{kind}-{nth}-") for n in os.listdir(self.stub)):
                return
            time.sleep(0.02)
        self.fail(f"no hold reached at {kind} {nth}; log {self.log()!r}")

    def release(self, kind, nth):
        open(os.path.join(self.stub, f"release-{kind}-{nth}"), "w").close()

    def held(self, nth, mode="events", cmd=None):
        """A run stopped in its range read `nth`."""
        for name in os.listdir(self.stub):
            if name.startswith(("held-", "release-")):
                os.remove(os.path.join(self.stub, name))
        self.scenario["holds"] = [{"kind": "range", "nth": nth}]
        self.save()
        p = self.start(mode, cmd=cmd)
        self.wait_held("range", nth)
        return p

    def go_on(self, p, nth):
        self.scenario["holds"] = []
        self.save()
        self.release("range", nth)
        self.assertEqual(p.wait(timeout=120), 0, self.log())

    def queued(self):
        return sorted(n for n in os.listdir(os.path.join(self.state, "queue")) if n.endswith(".json"))

    def rejected(self):
        return sorted(n for n in os.listdir(os.path.join(self.state, "rejected")) if n.endswith(".json"))

    def read_state(self):
        with open(os.path.join(self.state, "state.json")) as f:
            return json.load(f)

    def write_state(self, state):
        with open(os.path.join(self.state, "state.json"), "w") as f:
            json.dump(state, f)

    def gaps(self, number):
        return [e for e in self.rx.events() if e["channel"] == "kvakk-sender" and e["id"] == number]


class Heartbeat(Base):
    def test_contents_defender_over_cim_in_a_child_and_versions(self):
        p = self.run_sender()
        (endpoint, data, auth), = self.rx.requests
        self.assertEqual((endpoint, auth), ("heartbeat", f"Bearer {TOKEN}"))
        hb = json.loads(data)
        self.assertEqual((hb["host"], hb["sender"]), ("server-01", f"kvakk-sender {REPORTER_VERSION}"))
        self.assertRegex(hb["sent"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$")
        self.assertEqual((hb["queue"], hb["rejected"]), (0, 0))
        self.assertEqual(hb["defender"], {"realtime": True, "behavior": True, "tamper": True,
                                          "signatures": "2025-01-01T06:00:00.0000000Z", "threats": 1})
        self.assertEqual(hb["version"], {"reporter": {"name": "kvakk-sender", "version": REPORTER_VERSION},
                                         "tailscale": "1.80.3"})
        self.assertNotIn("read", hb)
        cim = [c for c in self.calls() if c["kind"] == "cim"]
        self.assertEqual([c["class"] for c in cim], ["MSFT_MpComputerStatus", "MSFT_MpThreat"])
        self.assertTrue(all(c["pid"] != p.pid for c in cim), "CIM queried in a child pwsh")
        self.assertEqual(self.queued(), [])

    def test_defender_errors_are_reported_alone(self):
        # Each failure is read twice, the retry after defender_retry_seconds
        # (kvakk#40).
        self.config(defender_retry_seconds=2)
        self.scenario["defender"] = {"error": "Invalid namespace"}
        self.save()
        self.run_sender()
        self.assertEqual(set(self.rx.bodies("heartbeat")[0]["defender"]), {"error"})
        self.assertIn("Invalid namespace", self.rx.bodies("heartbeat")[0]["defender"]["error"])
        status = [c for c in self.calls() if c["kind"] == "cim" and c["class"] == "MSFT_MpComputerStatus"]
        self.assertEqual(len(status), 2)
        self.assertNotEqual(status[0]["pid"], status[1]["pid"], "each read in a child of its own")
        self.assertIn("Defender state read failed, retrying in 2 s:", self.log())
        self.config()
        status = dict(DEFENDER_OK["status"])
        del status["IsTamperProtected"]
        self.scenario["defender"] = {"status": status, "threats": []}
        self.save()
        self.run_sender()
        self.assertIn("IsTamperProtected", self.rx.bodies("heartbeat")[1]["defender"]["error"])
        self.scenario["defender"] = {"status": DEFENDER_OK["status"], "threats": [{"ThreatID": 3}]}
        self.save()
        self.run_sender()
        self.assertIn("IsActive", self.rx.bodies("heartbeat")[2]["defender"]["error"])

    @waits(8)
    def test_defender_read_failing_once_is_read_again(self):
        # Just after a resume from sleep the first read fails and the next
        # one works (kvakk#40): the heartbeat carries the state, not the
        # error.
        self.config(defender_retry_seconds=8)
        self.scenario["defender"]["status"]["RealTimeProtectionEnabled"] = "False"
        self.save()
        p = self.start()
        deadline = time.monotonic() + 60
        while "retrying in 8 s" not in self.log():
            self.assertLess(time.monotonic(), deadline, "no retry logged")
            time.sleep(0.05)
        self.assertEqual(self.rx.bodies("heartbeat"), [], "the heartbeat waits for the retry")
        retried = datetime.datetime.now(datetime.timezone.utc)
        self.scenario["defender"] = json.loads(json.dumps(DEFENDER_OK))
        self.save()
        self.assertEqual(p.wait(timeout=120), 0)
        hb, = self.rx.bodies("heartbeat")
        self.assertEqual(hb["defender"], {"realtime": True, "behavior": True, "tamper": True,
                                          "signatures": "2025-01-01T06:00:00.0000000Z", "threats": 1})
        # sent is taken after the retry, so the heartbeat is still fresh.
        sent = datetime.datetime.strptime(hb["sent"][:26], "%Y-%m-%dT%H:%M:%S.%f").replace(
            tzinfo=datetime.timezone.utc)
        self.assertGreaterEqual(sent, retried)

    def test_defender_rejects_a_string_in_a_boolean_property(self):
        self.scenario["defender"]["status"]["IsTamperProtected"] = "False"
        self.save()
        self.run_sender()
        self.assertEqual(set(self.rx.bodies("heartbeat")[0]["defender"]), {"error"})
        self.assertEqual(sum(c.get("class") == "MSFT_MpComputerStatus" for c in self.calls()), 2)

    def test_defender_requires_exactly_one_status(self):
        self.scenario["defender"]["status"] = [DEFENDER_OK["status"]] * 2
        self.save()
        self.run_sender()
        self.assertEqual(set(self.rx.bodies("heartbeat")[0]["defender"]), {"error"})
        self.assertIn("expected one", self.rx.bodies("heartbeat")[0]["defender"]["error"])

    def test_null_is_no_default(self):
        for key in ("run_budget_seconds", "tailnet", "defender_retry_seconds"):
            self.config(**{key: None})
            self.run_sender("events", code=1)
            self.assertIn(key, self.log())

    def refuses(self, word, mode="events", **extra):
        """The run fails on this config, and says why, before it makes or
        captures anything."""
        self.config(**extra)
        before = len(self.log())
        self.run_sender(mode, code=1)
        self.assertIn(word, self.log()[before:], extra)
        self.assertFalse(os.path.exists(os.path.join(self.state, "queue")), extra)
        self.assertEqual((self.rx.requests, self.calls()), ([], []), extra)

    def test_a_host_is_required_and_a_host_name(self):
        self.refuses("no host", host=ABSENT)
        bad = ("", None, 7, "server_01", "-server", "server-", "a.b", "s\u00e9rver", "a" * 64, "server-01\n")
        for host in bad:
            self.refuses("host must be a host name", host=host)
        for host in (None, "", "server_01"):
            self.refuses("host must be a host name", host=host, tailnet=True)
        self.config(host="A" * 63)
        self.run_sender("events")

    def test_a_token_goes_over_https_or_to_this_machine(self):
        for url in (ABSENT, "", None):
            self.refuses("", url=url)
        port = self.rx.port
        for url in ("http://kvakk.example.org/v1/", f"http://localhost:{port}/v1/", "http://127.0.0.2/v1/",
                    "http://127.0.0.1.example.org/v1/", f"http://127.0.0.1:{port}@example.org/v1/",
                    f"http://user@127.0.0.1:{port}/v1/", f"http://127.0.0.1:{port}", "http://127.0.0.1:/v1/",
                    "ftp://127.0.0.1/v1/", "//127.0.0.1/v1/", "https://", "https:///v1/", " https://kvakk.example.org/v1/"):
            self.refuses("url must be https://", url=url)
        # Accepted, though nothing answers there: the post is kept.
        os.remove(os.path.join(self.state, "token"))
        for url in ("https://kvakk.example.org/v1/", "HTTPS://kvakk.example.org/v1/", "http://[::1]:9/v1/"):
            self.config(url=url)
            self.run_sender("events")

    def test_a_token_in_plain_http_goes_past_a_proxy(self):
        proxy = self.use_proxy()
        self.run_sender()
        (endpoint, _, auth), = self.rx.requests
        self.assertEqual((endpoint, auth), ("heartbeat", f"Bearer {TOKEN}"))
        self.assertEqual((proxy.requests, proxy.tunnels), ([], []))

    @unittest.skipUnless(EXE, "the compiled sender's environment proxy")
    def test_https_asks_the_proxy_for_a_tunnel_without_the_token(self):
        # Off Windows the executable has no TLS. Refuse the tunnel before
        # the handshake and check that the heartbeat stays queued.
        proxy = self.use_proxy()
        target = f"127.0.0.1:{self.rx.port}"
        self.config(url=f"https://{target}/v1/")
        self.run_sender()
        self.assertEqual(proxy.requests, [])
        self.assertTrue(proxy.tunnels)
        self.assertEqual(set(proxy.tunnels), {(target, None)})
        self.assertEqual(len(self.queued()), 1)

    @waits(10)
    def test_the_cli_deadline_includes_inherited_output(self):
        open(os.path.join(self.files, "Tailscale", "tailscale.exe.inherit"), "w").close()
        self.run_sender()
        self.assertNotIn("tailscale", self.rx.bodies("heartbeat")[0]["version"])
        self.assertIn("timed out", self.log())

    def test_defender_retry_must_be_a_whole_number_in_range(self):
        for bad in (0, 31, None):
            self.config(defender_retry_seconds=bad)
            before = len(self.log())
            self.run_sender(code=1)
            self.assertIn("defender_retry_seconds must be a whole number from 1 to 30", self.log()[before:], bad)
        self.assertEqual(self.rx.requests, [])

    def test_tailscale_left_out_unless_a_version(self):
        for output in (None, "1.80.3-t1234\n", "v1.80\n", "1.4294967296\n", ""):
            self.tailscale(output)
            self.run_sender()
            self.assertNotIn("tailscale", self.rx.bodies("heartbeat")[-1]["version"], output)
        self.tailscale("1.4294967295\n")
        self.run_sender()
        self.assertEqual(self.rx.bodies("heartbeat")[-1]["version"]["tailscale"], "1.4294967295")

    def test_unacknowledged_heartbeat_is_queued_and_resent_byte_for_byte(self):
        self.rx.answer = lambda e, b: (200, b'{"ok":true,"id":"someone-else"}')
        self.run_sender()
        self.assertEqual(len(self.queued()), 1)
        first = self.rx.requests[0][1]
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender()
        sent = [d for _, d, _ in self.rx.requests]
        self.assertEqual(sent[-1], first, "fresh heartbeat first, then the queued one as it was")
        self.assertEqual(json.loads(sent[-2])["queue"], 1)
        self.assertEqual(self.queued(), [])

    def test_refused_heartbeat_goes_to_rejected_and_is_counted(self):
        self.rx.answer = lambda e, b: refused(400)
        self.run_sender()
        self.assertEqual((self.queued(), len(self.rejected())), ([], 1))
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender()
        self.assertEqual(self.rx.bodies("heartbeat")[-1]["rejected"], 1)

    def test_no_token_queues_and_sends_nothing(self):
        os.remove(os.path.join(self.state, "token"))
        self.run_sender()
        self.assertEqual((self.rx.requests, len(self.queued())), ([], 1))


# A stalled request ends at the sender's 30 s; well short of the 100 s that
# is .NET's own default, and with room for a loaded machine.
STALL_LIMIT = 80


class Answers(Base):
    """Every answer but kvakk's own leaves the post queued, and the next run
    sends it again, byte for byte."""

    def kept_then_resent(self, answer):
        self.rx.answer = answer
        self.run_sender()
        self.assertEqual(len(self.queued()), 1)
        first = self.rx.requests[0][1]
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender()
        self.assertEqual(self.rx.requests[-1][1], first)
        self.assertEqual(self.queued(), [])

    def test_an_ignorable_character_changes_the_echoed_id(self):
        self.kept_then_resent(lambda e, b: stored(e, b["id"] + "\u00ad"))

    def test_lost_answer(self):
        self.kept_then_resent(lambda e, b: "drop")

    def test_truncated_answer(self):
        def short(e, b):
            status, data = stored(e, b["id"])
            return status, data, len(data) + 10
        self.kept_then_resent(short)

    def test_chunked_answer_missing_its_last_chunk(self):
        self.kept_then_resent(lambda e, b: ("chunked", *stored(e, b["id"]), False))

    def test_complete_chunked_answer_is_stored(self):
        self.rx.answer = lambda e, b: ("chunked", *stored(e, b["id"]), True)
        self.run_sender()
        self.assertEqual(len(self.rx.requests), 1)
        self.assertEqual(self.queued(), [])

    def test_answers_that_are_not_kvakks(self):
        for answer in ((200, b"<html>proxy</html>"), (502, b""), (401, b""),
                       (403, b'{"ok":false,"refused":"x"}'), (400, b"Bad Request"),
                       (400, b'{"ok":false,"refused":3}'), (200, b'{"ok":1,"id":"x"}')):
            self.rx.answer = lambda e, b, a=answer: a
            self.run_sender()
        self.assertEqual(len(self.queued()), 7)
        self.assertEqual(self.rejected(), [])

    def test_duplicate_member_names_are_not_kvakks(self):
        self.rx.answer = lambda e, b: (200, ('{"ok":true,"id":"%s","x":{"a":1,"a":2}}' % b["id"]).encode())
        self.run_sender()
        self.assertEqual(len(self.queued()), 1)

    @waits(30)
    def test_stalled_answer_is_cut_off_and_kept(self):
        # Only the fresh heartbeat's: the same run then tries it from the
        # queue, and that stall is Queue's case, so that the two 30 s
        # bounds pass side by side.
        answers = iter(["stall", (503, b"")])
        started = time.monotonic()
        self.kept_then_resent(lambda e, b: next(answers))
        self.assertLess(time.monotonic() - started, STALL_LIMIT)


class Capture(Base):
    channels = {"Security": [1102, 4624, 4719, 4778], "System": [104, 7036]}

    def test_first_run_with_nothing_recent_reads_the_newest(self):
        self.records("Security", [event("Security", 10, 1102), event("Security", 11, 1102)])
        self.run_sender("events")
        self.assertEqual([e["record"] for e in self.rx.events()], [11])
        self.assertEqual(self.rx.bodies("heartbeat"), [], "an event run builds no heartbeat")
        self.assertEqual(self.read_state()["anchors"]["Security"], {"record": 11, "time": rtime(11)})

    def test_event_wire_shape_and_selection(self):
        sec = [event("Security", 1, 4719)]
        sec += [event("Security", r, 4624, [("TargetUserSid", "S-1-5-21-1"), ("LogonType", lt)])
                for r, lt in ((2, "2"), (3, "3"), (4, "10"), (5, "11"), (6, " 2"))]
        sec += [event("Security", 7, 4624, [("LogonType", "2"), ("LogonType", "2")]),
                event("Security", 8, 4624, [("LogonType", "2")], provider="Other"),
                event("Security", 9, 4688), event("Security", 10, 1102, [("", "unnamed"), ("x", "1"), ("x", "2")]),
                event("Security", 11, 4624, [("LogonType", "7")])]
        self.records("Security", sec[:1])
        self.run_sender("events")
        self.records("Security", sec)
        self.run_sender("events")
        got = self.rx.events()
        self.assertEqual([e["record"] for e in got], [1, 2, 4, 5, 10, 11])
        last = got[-2]
        self.assertEqual(last, {"channel": "Security", "provider": "Microsoft-Windows-Security-Auditing",
                                "id": 1102, "record": 10, "time": rtime(10), "level": 4,
                                "fields": [["", "unnamed"], ["x", "1"], ["x", "2"]]})
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 11)

    def test_7036_sql_stop_and_unreadable_binary(self):
        self.records("System", [event("System", 1, 104)])
        self.run_sender("events")
        recs = [event("System", 1, 104),
                event("System", 2, 7036, [("param1", "SQL Server"), ("param2", "stopped")], binary=utf16hex("MSSQL$INST/1")),
                event("System", 3, 7036, [("param1", "Print"), ("param2", "stopped")], binary=utf16hex("Spooler/1")),
                event("System", 4, 7036, [("param1", "SQL Server"), ("param2", "stopped")], binary="ABC"),
                event("System", 5, 7036, [("param1", "x")])]
        self.records("System", recs)
        self.rx.requests.clear()
        self.run_sender("events")
        got = self.rx.events()
        self.assertEqual([(e["id"], e["record"]) for e in got], [(7036, 2), (4, 0), (4, 0)])
        self.assertEqual(got[0]["fields"], [["param1", "SQL Server"], ["param2", "stopped"],
                                            ["service", "MSSQL$INST"]])
        self.assertEqual(got[1]["fields"], [["record", "4"], ["reason", "undecodable"],
                                            ["param1", "SQL Server"], ["param2", "stopped"]])
        self.assertEqual(got[2]["fields"], [["record", "5"], ["reason", "missing"], ["param1", "x"]])

    def test_a_sql_server_restart_goes_out_with_its_reason_first(self):
        # kvakk#62: Application is read before System, whatever the config's
        # order, so the 17147 is ahead of the stop it explains.
        self.channels = {"System": [104, 7036], "Application": [17147]}
        self.config()
        name = [("param1", "SQL Server (X)")]
        self.records("System", [event("System", 1, 104)])
        self.records("Application", [event("Application", 1, 1000)])
        self.run_sender("events")
        self.records("System", [
            event("System", 1, 104),
            event("System", 2, 7036, name + [("param2", "stopped")], binary=utf16hex("MSSQL$X/1")),
            event("System", 3, 7036, name + [("param2", "start pending")], binary=utf16hex("MSSQL$X/2")),
            event("System", 4, 7036, name + [("param2", "running")], binary=utf16hex("MSSQL$X/4")),
            event("System", 5, 7036, [("param1", "Agent")], binary=utf16hex("SQLAgent$X/4")),
            event("System", 6, 7036, name, provider="Other", binary=utf16hex("MSSQL$X/4"))])
        self.records("Application", [
            event("Application", 1, 1000),
            event("Application", 2, 17147, provider="MSSQL$X"),
            event("Application", 3, 17147, provider="Other")])
        self.rx.requests.clear()
        self.run_sender("events")
        got = self.rx.events()
        self.assertEqual([(e["channel"], e["provider"], e["id"]) for e in got],
                         [("Application", "MSSQL$X", 17147), ("System", "Service Control Manager", 7036),
                          ("kvakk-sender", "kvakk-sender", 6)])
        self.assertEqual((got[2]["time"], got[2]["fields"]),
                         (rtime(4), [["record", "4"], ["service", "MSSQL$X"],
                                     ["param1", "SQL Server (X)"], ["param2", "running"]]))

    def test_events_posts_state_the_boot_and_a_split_keeps_it(self):
        self.records("Security", [event("Security", r, 1102) for r in (1, 2)])
        self.run_sender("events")
        self.assertNotIn("boot", self.rx.bodies("events")[0], "none is known")
        self.scenario["boot"] = "2025-01-01T00:00:01.5Z"
        self.records("Security", [event("Security", r, 1102) for r in (1, 2, 3, 4)])
        self.rx.requests.clear()
        # Too large as a whole; the halves are built after another boot.
        self.rx.answer = lambda e, b: refused(413) if len(b["events"]) > 1 else (503, b"")
        self.run_sender("events")
        self.scenario["boot"] = "2025-01-01T09:00:00Z"
        self.save()
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual([(b["boot"], len(b["events"])) for b in self.rx.bodies("events")][-2:],
                         [("2025-01-01T00:00:01.5000000Z", 1)] * 2)
        self.run_sender("periodic")
        self.assertNotIn("boot", self.rx.bodies("heartbeat")[-1])

    def test_cleared_log_is_gap_1_and_reads_the_new_log(self):
        self.records("Security", [event("Security", 50, 1102)])
        self.run_sender("events")
        self.records("Security", [event("Security", 1, 1102, shift=900), event("Security", 2, 4719, shift=900)])
        self.run_sender("events")
        gap, = self.gaps(1)
        self.assertEqual(gap["fields"], [["channel", "Security"], ["anchor record", "50"],
                                         ["anchor time", rtime(50)], ["oldest", "1"], ["newest", "2"]])
        self.assertEqual([e["record"] for e in self.rx.events() if e["channel"] == "Security"], [50, 1, 2])

    def test_every_failed_pass_sends_gap_2_and_no_read_time(self):
        self.scenario["channels"]["System"] = {"error": "The RPC server is unavailable"}
        self.save()
        self.run_sender("events")
        self.run_sender("periodic")
        gaps = self.gaps(2)
        self.assertEqual(len(gaps), 2)
        self.assertEqual(gaps[0]["fields"], [["channel", "System"], ["error", "The RPC server is unavailable"]])
        self.run_sender("periodic")
        self.assertEqual(set(self.rx.bodies("heartbeat")[-1]["read"]), {"Security"})

    def test_continuity_changing_during_the_read_discards_the_pass(self):
        self.records("Security", [event("Security", 5, 1102)])
        self.run_sender("events")
        self.records("Security", [event("Security", r, 1102) for r in (5, 6, 7)])
        self.scenario["holds"] = [{"kind": "range", "nth": 1}]
        self.save()
        p = self.start("events")
        self.wait_held("range", 1)
        # The log is cleared and refilled while the range is being read: the
        # anchor's record is gone when the after-check runs.
        self.scenario["holds"] = []
        self.records("Security", [event("Security", r, 1102, shift=500) for r in (1, 2)])
        self.release("range", 1)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        recs = [e["record"] for e in self.rx.events() if e["channel"] == "Security"]
        self.assertEqual(recs, [5, 1, 2], "nothing of the discarded read, the new log after id 1")
        self.assertEqual(len(self.gaps(1)), 1)


class FirstRead(Base):
    """kvakk#50: a channel with no anchor is read from where the sender's duty
    for it began, not from whatever record is the newest by then."""

    channels = {"Security": [1102, 4719]}
    OLD = 86400

    def at(self, record, ago, number=1102, **extra):
        """A record written `ago` seconds before now."""
        t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=ago)
        e = event("Security", record, number)
        return {"xml": e["xml"].replace(rtime(record), t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"), **extra}

    def sent(self):
        return [e["record"] for e in self.rx.events() if e["channel"] == "Security"]

    def unreadable(self):
        return [int(dict(e["fields"])["record"]) for e in self.gaps(5)]

    def capture(self, recs):
        self.records("Security", recs)
        self.run_sender("events")

    def backdate(self, seconds):
        """The first capture was `seconds` ago."""
        state = self.read_state()
        t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=seconds)
        self.assertEqual(set(state["starts"]), {"Security"})
        state["starts"]["Security"] = t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        self.write_state(state)

    def swapped(self, recs, new, nth=1):
        """A capture of `recs` whose log becomes `new` as range read `nth`
        starts."""
        self.records("Security", recs)
        self.scenario["holds"] = [{"kind": "range", "nth": nth}]
        self.save()
        p = self.start("events")
        self.wait_held("range", nth)
        self.scenario["holds"] = []
        self.records("Security", new)
        self.release("range", nth)
        self.assertEqual(p.wait(timeout=120), 0, self.log())

    def test_the_last_minutes_are_read_and_nothing_older(self):
        self.capture([self.at(1, self.OLD), self.at(2, 720), self.at(3, 480), self.at(4, 60), self.at(5, 1, 4688)])
        self.assertEqual(self.sent(), [3, 4])
        state = self.read_state()
        self.assertEqual(state["anchors"]["Security"]["record"], 5)
        self.assertNotIn("starts", state)
        self.assertEqual((self.gaps(1), self.gaps(2)), ([], []))

    def test_a_clock_set_back_hides_no_recent_record(self):
        self.capture([self.at(1, self.OLD), self.at(2, 60), self.at(3, self.OLD), self.at(4, self.OLD), self.at(5, 1)])
        self.assertEqual(self.sent(), [2, 3, 4, 5])

    def test_a_log_recorded_empty_is_read_from_its_oldest_record(self):
        self.run_sender("events")
        self.assertIn("Security", self.read_state()["read"])
        self.capture([self.at(1, self.OLD), self.at(2, self.OLD), self.at(3, 1)])
        self.assertEqual(self.sent(), [1, 2, 3])
        self.assertEqual(self.gaps(1), [])

    def test_a_log_emptied_by_a_clear_is_read_from_its_oldest_record(self):
        # An anchor from a read that never came to the end: no read time yet.
        self.write_state({"anchors": {"Security": {"record": 50, "time": rtime(50)}}, "read": {}})
        self.capture([])
        self.assertEqual(len(self.gaps(1)), 1)
        state = self.read_state()
        self.assertEqual((state["anchors"], "Security" in state["read"]), ({}, True))
        self.capture([self.at(1, self.OLD), self.at(2, 1)])
        self.assertEqual(self.sent(), [1, 2])
        self.assertEqual(len(self.gaps(1)), 1)

    def test_a_read_time_that_is_none_does_not_make_a_log_empty(self):
        self.write_state({"anchors": {}, "read": {"Security": "yesterday"}})
        self.capture([self.at(1, self.OLD), self.at(2, 1)])
        self.assertEqual(self.sent(), [2])

    def test_a_first_read_that_failed_goes_back_to_where_it_first_began(self):
        self.scenario["channels"]["Security"] = {"error": "The RPC server is unavailable"}
        self.save()
        self.run_sender("events")
        self.backdate(3600)
        self.run_sender("events")
        self.capture([self.at(1, 3700), self.at(2, 3500), self.at(3, 1)])
        self.assertEqual(self.sent(), [2, 3])
        self.assertEqual(len(self.gaps(2)), 2)
        self.assertNotIn("starts", self.read_state())

    def test_a_start_noted_by_a_clock_ahead_shortens_no_first_read(self):
        self.scenario["channels"]["Security"] = {"error": "The RPC server is unavailable"}
        self.save()
        self.run_sender("events")
        self.backdate(-3600)
        self.capture([self.at(1, self.OLD), self.at(2, 300), self.at(3, 1)])
        self.assertEqual(self.sent(), [2, 3])

    def test_a_busy_channel_is_read_past_a_slice_and_to_its_end(self):
        recs = [self.at(1, self.OLD), self.at(2, 500)] + [self.at(r, 400, 4688) for r in range(3, 2500)]
        self.capture(recs + [self.at(2500, 1)])
        self.assertEqual(self.sent(), [2, 2500])
        self.assertIn("Security", self.read_state()["read"])

    def test_the_walk_back_ends_at_a_slice_with_nothing_recent(self):
        # The newest 2000 begin with a recent one, the 2000 before have none.
        recs = [self.at(1, 500)] + [self.at(r, self.OLD, 4688) for r in range(2, 2002)]
        recs += [self.at(2002, 400)] + [self.at(r, 300, 4688) for r in range(2003, 4001)]
        self.capture(recs + [self.at(4001, 1)])
        self.assertEqual(self.sent(), [2002, 4001])
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 4001)

    def test_with_nothing_recent_in_the_newest_slice_only_the_newest_is_read(self):
        recs = [self.at(1, 500)] + [self.at(r, self.OLD, 4688) for r in range(2, 2001)]
        self.capture(recs + [self.at(2001, self.OLD)])
        self.assertEqual(self.sent(), [2001])

    def test_a_record_of_unknown_time_before_a_slice_goes_with_its_first(self):
        lost = {"render_error": "no XML"}
        recs = [self.at(r, self.OLD, 4688) for r in range(1, 9)] + [self.at(9, self.OLD, **lost), self.at(10, 500, **lost)]
        self.capture(recs + [self.at(r, 400, 4688) for r in range(11, 2010)] + [self.at(2010, 1)])
        self.assertEqual((self.sent(), self.unreadable()), ([2010], [9, 10]))

    def test_an_old_record_before_a_slice_parts_it_from_one_of_unknown_time(self):
        lost = {"render_error": "no XML"}
        recs = [self.at(r, self.OLD, 4688) for r in range(1, 9)] + [self.at(9, self.OLD, **lost), self.at(10, self.OLD)]
        self.capture(recs + [self.at(r, 400, 4688) for r in range(11, 2010)] + [self.at(2010, 1)])
        self.assertEqual((self.sent(), self.unreadable()), ([2010], []))

    def test_times_are_compared_to_the_millisecond(self):
        def at(record, fraction):
            return {"xml": event("Security", record, 1102)["xml"].replace(rtime(record), f"2025-01-01T12:00:00.{fraction}Z")}
        self.write_state({"anchors": {}, "read": {}, "starts": {"Security": "2025-01-01T12:00:00.1239000Z"}})
        self.capture([at(1, "1229999"), at(2, "1231000"), self.at(3, 1)])
        self.assertEqual(self.sent(), [2, 3])

    def test_a_record_of_unknown_time_goes_with_the_one_after_it(self):
        lost = {"render_error": "no XML"}
        self.capture([self.at(1, self.OLD, **lost), self.at(2, self.OLD), self.at(3, 60, **lost), self.at(4, 60)])
        self.assertEqual((self.sent(), self.unreadable()), ([4], [3]))

    def test_a_record_that_cannot_be_fetched_does_not_end_the_walk(self):
        gone = {"fetch_error": "The data is invalid"}
        # Record 3 stays out: the walk went on past 2 and found 4.
        self.capture([self.at(1, self.OLD), self.at(2, self.OLD, **gone), self.at(3, self.OLD), self.at(4, 60),
                      self.at(5, 30, **gone), self.at(6, 1)])
        self.assertEqual((self.sent(), self.unreadable()), ([4, 6], [5]))
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 6)

    def test_a_log_cleared_during_the_walk_is_read_by_the_next_run(self):
        # Refilled as far as the newest number before.
        new = [self.at(r, 30 - r, 4719) for r in (1, 2, 3)]
        self.swapped([self.at(r, 60 - r) for r in (1, 2, 3)], new)
        self.assertEqual((self.sent(), self.read_state()["anchors"]), ([], {}))
        gap, = self.gaps(2)
        self.assertEqual(dict(gap["fields"])["error"], "the log moved during its first read")
        self.rx.requests.clear()
        self.run_sender("events")
        self.assertEqual([(e["id"], e["record"]) for e in self.rx.events()], [(4719, 1), (4719, 2), (4719, 3)])

    def test_a_log_wrapping_during_the_first_read_is_read_from_what_is_left(self):
        for nth in (1, 2):    # the walk, then the read itself
            recs = [self.at(r, 60 - r) for r in range(1, 6)]
            self.swapped(recs, recs[2:], nth)
            self.assertEqual(self.sent(), [3, 4, 5])
            self.assertEqual(self.gaps(1), [])
            self.tearDown()
            self.setUp()

    @waits(15)
    def test_a_walk_cut_by_the_run_budget_leaves_nothing_of_its_slice_out(self):
        self.config(run_budget_seconds=15)
        self.records("Security", [self.at(1, self.OLD), self.at(2, self.OLD, fetch_error="The data is invalid"),
                                  self.at(3, 60), self.at(4, 1)])
        self.scenario["holds"] = [{"kind": "range", "nth": 1}]
        self.save()
        p = self.start("events")
        self.wait_held("range", 1)
        time.sleep(15.5)
        self.scenario["holds"] = []
        self.save()
        self.release("range", 1)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        self.assertIn("its first read starts at record 1", self.log())
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 1)
        self.run_sender("events")
        self.assertEqual((sorted(self.sent()), self.unreadable()), ([1, 3, 4], [2]))

    def test_either_sender_begins_where_the_other_one_would_have(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]

        def run(cmd):
            p = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=180, check=False)
            self.assertEqual(p.returncode, 0, f"{p.stdout!r} {p.stderr!r} {self.log()!r}")
        for first, second in ((ps, exe), (exe, ps)):
            self.scenario["channels"]["Security"] = {"error": "The RPC server is unavailable"}
            self.save()
            run(first)
            self.backdate(3600)
            self.records("Security", [self.at(1, 3700), self.at(2, 3500), self.at(3, 1)])
            run(second)
            self.assertEqual(self.sent(), [2, 3])
            self.records("Security", [])
            run(first)
            self.records("Security", [self.at(1, self.OLD), self.at(2, 1)])
            run(second)
            self.assertEqual(self.sent(), [2, 3, 1, 2])
            self.tearDown()
            self.setUp()


class BadRecords(Base):
    """kvakk#64: a character XML 1.0 does not allow hides no event, and no
    one record stops its channel."""

    channels = {"Security": [1102, 4719], SYSMON: [1, 11]}
    BUILD = "C:\\x\\MSBuild.exe"

    def process(self, record, command, **extra):
        return {**event(SYSMON, record, 1, [("Image", self.BUILD), ("CommandLine", command)]), **extra}

    def unreadable(self, channel=None):
        """The id 5 reports, as (channel, record, event ID)."""
        out = []
        for e in self.gaps(5):
            self.assertEqual([n for n, _ in e["fields"]], ["channel", "record", "event", "error"])
            f = dict(e["fields"])
            self.assertTrue(f["error"])
            self.assertLessEqual(len(f["error"]), 300)
            if channel in (None, f["channel"]):
                out.append((f["channel"], int(f["record"]), f["event"]))
        return out

    def sent(self, channel):
        return [e["record"] for e in self.rx.events() if e["channel"] == channel]

    def anchored(self, channel, recs):
        """Runs once over `recs`, so the anchor is on the last of them."""
        self.records(channel, recs)
        self.run_sender("events")
        self.rx.requests.clear()

    def settled(self, channel, record):
        """The channel is read to its end, on `record`, with no gap, and one
        more pass sends nothing again."""
        self.assertEqual((self.gaps(1), self.gaps(2)), ([], []), self.log())
        self.assertEqual(self.read_state()["anchors"][channel]["record"], record)
        before = len(self.rx.events())
        self.run_sender("events")
        self.assertEqual(self.rx.events()[before:], [])
        self.assertIn(channel, self.read_state()["read"])

    def test_a_disallowed_character_is_shown_and_the_event_sent(self):
        first = event(SYSMON, 1, 5)
        self.anchored(SYSMON, [first])
        raw = event(SYSMON, 4, 1, [("Image", self.BUILD), ("CommandLine", "x")])["xml"]
        self.records(SYSMON, [
            first,
            self.process(2, "a\x07b\x1b\t\x0c\x7f\ufffe\uffffc", message="m\x07&#7;"),
            # Several in a row, by reference too, and text that only looks
            # like a reference.
            {"xml": event(SYSMON, 3, 1, [("Image", self.BUILD), ("CommandLine", "@")])["xml"].replace(
                "@", "&#7;&#x001B;&#xD800;&#65535;&#x41;&amp;#7;")},
            # An unpaired surrogate, a pair and a NUL, which JSON cannot carry
            # to both senders.
            {"xml16": raw.replace(">x<", ">\ud83dq\U0001f600\0z<").encode("utf-16-le", "surrogatepass").hex()},
            self.process(5, "last\x01")])
        self.run_sender("events")
        got = [e for e in self.rx.events() if e["channel"] == SYSMON]
        self.assertEqual([dict(e["fields"])["CommandLine"] for e in got],
                         ["a\u2407b\u241b\t\u240c\x7f\ufffd\ufffdc", "\u2407\u241b\ufffd\ufffdA&#7;",
                          "\ufffdq\U0001f600\u2400z", "last\u2401"])
        self.assertEqual([(e["record"], e["time"]) for e in got], [(r, rtime(r)) for r in (2, 3, 4, 5)])
        self.assertEqual(got[0]["message"], "m\u2407&#7;")
        self.assertEqual(self.unreadable(), [])
        self.settled(SYSMON, 5)
        self.assertEqual(self.read_state()["anchors"][SYSMON], {"record": 5, "time": rtime(5)})

    def test_a_disallowed_character_changes_no_judgment(self):
        self.config(file_activity={"files": 2, "notes": 2, "minutes": 10})
        first = event(SYSMON, 1, 5)
        self.anchored(SYSMON, [first])
        guid = "{11111111-2222-3333-4444-555555555555}"

        def file(record, target):
            return event(SYSMON, record, 11, [("ProcessGuid", guid), ("Image", "C:\\x\\e.exe"),
                                              ("UtcTime", "2025-01-01 00:00:01.000"), ("TargetFilename", target)])
        self.records(SYSMON, [
            first, file(2, "C:\\d\x07\\a\x02.sorry"), file(3, "C:\\d\\b\x03.txt"),
            # Not selected without the character, so not with it.
            event(SYSMON, 4, 1, [("Image", "C:\\x\\cmd.exe"), ("CommandLine", "\x07")])])
        self.run_sender("events")
        self.assertEqual(self.sent(SYSMON), [2])
        report, = self.gaps(3)
        self.assertEqual((dict(report["fields"])["count"], dict(report["fields"])["target"]),
                         ("2", "C:\\d\\b\u2403.txt"))
        self.settled(SYSMON, 4)

    def test_a_stuck_sender_reads_on_from_its_anchor(self):
        # What a sender before the fix leaves: the anchor before the bad
        # record, and its last good read time.
        old = "2025-01-01T00:00:00.0000000Z"
        self.write_state({"anchors": {SYSMON: {"record": 7, "time": rtime(7)}}, "read": {SYSMON: old}})
        self.records(SYSMON, [event(SYSMON, r, 5) for r in range(5, 8)]
                     + [self.process(8, "\x07"), self.process(9, "ok"), event(SYSMON, 10, 5), self.process(11, "\x07")])
        self.run_sender("events")
        self.assertEqual(self.sent(SYSMON), [8, 9, 11])
        self.assertNotEqual(self.read_state()["read"][SYSMON], old)
        self.settled(SYSMON, 11)

    def broken(self, channel, record, number):
        """A record whose XML is cut off in its data: no parser reads it."""
        e = event(channel, record, number, [("a", "b")])
        return {"xml": e["xml"].partition("</Data>")[0]}

    def test_records_that_do_not_parse_are_reported_once_and_passed(self):
        self.anchored("Security", [event("Security", 1, 4719)])
        self.records("Security", [event("Security", 1, 4719), self.broken("Security", 2, 1102),
                                  self.broken("Security", 3, 4719), event("Security", 4, 1102),
                                  # Not read by its ID: passed over unseen.
                                  self.broken("Security", 5, 4688),
                                  {**event("Security", 6, 1102), "render_error": "no XML"},
                                  self.broken("Security", 7, 1102)])
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [4])
        self.assertEqual(self.unreadable(), [("Security", 2, "1102"), ("Security", 3, "4719"),
                                             ("Security", 6, "1102"), ("Security", 7, "1102")])
        # Its own time, or the moment noticed for one that has none.
        times = [e["time"] for e in self.gaps(5)]
        self.assertEqual([times[i] for i in (0, 1, 3)], [rtime(r) for r in (2, 3, 7)])
        self.assertGreater(times[2], "2026")
        self.assertIn("record 2 could not be read", self.log())
        self.settled("Security", 7)
        self.records("Security", [self.broken("Security", 7, 1102), event("Security", 8, 1102)])
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [4, 8])
        self.settled("Security", 8)

    def test_a_first_read_starts_at_a_newest_record_that_does_not_parse(self):
        self.records("Security", [event("Security", 1, 1102), self.broken("Security", 2, 1102)])
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([], [("Security", 2, "1102")]))
        self.settled("Security", 2)

    def test_the_newest_record_without_any_xml_is_a_valid_anchor(self):
        lost = {**event("Security", 2, 1102), "render_error": "no XML"}
        self.anchored("Security", [event("Security", 1, 4719)])
        self.records("Security", [event("Security", 1, 4719), lost])
        self.run_sender("events")
        self.assertEqual(self.unreadable(), [("Security", 2, "1102")])
        self.settled("Security", 2)
        self.assertEqual(self.read_state()["anchors"]["Security"], {"record": 2, "time": ""})
        # The next records follow it, whether or not it reads by then.
        self.records("Security", [event("Security", r, 1102) for r in (2, 3)])
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [3])
        self.settled("Security", 3)

    def test_records_that_cannot_be_fetched_are_reported_once_and_passed(self):
        gone = "The data is invalid"
        self.anchored("Security", [event("Security", 1, 4719)])
        log = [event("Security", 1, 4719), event("Security", 2, 1102)]
        log += [{**event("Security", r, 1102), "fetch_error": gone} for r in (3, 4, 5)]
        log += [event("Security", 6, 1102), {**event("Security", 7, 1102), "fetch_error": gone}]
        self.records("Security", log)
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [2, 6])
        self.assertEqual(self.unreadable(), [("Security", r, "") for r in (3, 4, 5, 7)])
        self.assertEqual({dict(e["fields"])["error"] for e in self.gaps(5)}, {gone})
        self.settled("Security", 7)
        self.records("Security", log + [event("Security", 8, 1102)])
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [2, 6, 8])
        self.settled("Security", 8)

    def test_a_first_read_starts_at_a_newest_record_that_cannot_be_fetched(self):
        self.records("Security", [event("Security", 1, 1102),
                                  {**event("Security", 2, 1102), "fetch_error": "The data is invalid"}])
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([], [("Security", 2, "")]))
        self.settled("Security", 2)

    # Below, logs numbered from far above 1, as they are once cleared or wrapped:
    # the oldest number in Windows' metadata is then none of theirs.
    def lost(self, record):
        return {**event("Security", record, 1102), "fetch_error": "The data is invalid"}

    def test_an_unreadable_newest_record_is_numbered_as_the_log_is(self):
        self.records("Security", [event("Security", r, 1102) for r in (5755, 5756)] + [self.lost(5757)])
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([], [("Security", 5757, "")]))
        self.settled("Security", 5757)

    def test_an_unreadable_oldest_record_is_numbered_as_the_log_is(self):
        # The log wrapped just past the anchor, so nothing is lost.
        self.anchored("Security", [event("Security", 5755, 4719)])
        self.records("Security", [self.lost(5756)] + [event("Security", r, 1102) for r in (5757, 5758)])
        self.run_sender("events")
        self.assertEqual((self.gaps(1), self.gaps(2)), ([], []))
        self.assertEqual((self.sent("Security"), self.unreadable()), ([5757, 5758], [("Security", 5756, "")]))
        self.settled("Security", 5758)

    def test_a_log_that_numbers_neither_end_fails_until_it_goes_on(self):
        log = [self.lost(5755), event("Security", 5756, 1102), self.lost(5757)]
        self.records("Security", log)
        self.run_sender("events")
        self.assertEqual((len(self.gaps(2)), self.unreadable(), self.read_state()["anchors"]), (1, [], {}))
        self.records("Security", log + [event("Security", 5758, 1102)])
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([5758], [("Security", 5757, "")]))
        self.assertEqual((self.gaps(1), len(self.gaps(2))), ([], 1), "none but the first run's")
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 5758)

    def test_a_record_without_readable_system_values_is_judged_from_its_xml(self):
        self.anchored("Security", [event("Security", 1, 4719)])
        self.records("Security", [event("Security", 1, 4719)]
                     + [{**event("Security", r, n), "system_error": True} for r, n in ((2, 1102), (3, 4688))]
                     + [{**self.broken("Security", 4, 1102), "system_error": True}])
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([2], [("Security", 4, "")]))
        self.settled("Security", 4)

    def test_a_message_that_cannot_be_formatted_costs_only_the_message(self):
        self.anchored("Security", [event("Security", 1, 4719)])
        self.records("Security", [event("Security", 1, 4719)] + [
            {**event("Security", r, 1102), "message": "m", **({"message_error": "bad insert"} if r != 3 else {})}
            for r in (2, 3, 4)])
        self.run_sender("events")
        got = [(e["record"], e.get("message")) for e in self.rx.events()]
        self.assertEqual(got, [(2, None), (3, "m"), (4, None)])
        self.settled("Security", 4)

    def test_an_anchor_no_longer_readable_is_a_gap_and_not_a_stop(self):
        # Nothing shows the record is the one anchored: the log is read again
        # from its oldest record, and kvakk absorbs the repeats.
        self.anchored("Security", [event("Security", r, 4719) for r in (1, 2)])
        log = [event("Security", 1, 4719), {**event("Security", 2, 4719), "fetch_error": "The data is invalid"},
               event("Security", 3, 1102)]
        self.records("Security", log)
        self.run_sender("events")
        self.run_sender("events")
        self.assertEqual((len(self.gaps(1)), self.gaps(2)), (1, []))
        self.assertEqual((self.sent("Security"), self.unreadable()), ([1, 3], [("Security", 2, "")]))
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 3)

    def test_an_anchor_whose_time_is_no_longer_known_is_a_gap(self):
        # It is there by number, but may be another record's: the log could
        # have been cleared and refilled past it.
        good = [event("Security", r, 4719) for r in (1, 2)]
        timeless = {"xml": good[1]["xml"].replace(f' SystemTime="{rtime(2)}"', "")}
        for lost in ({**good[1], "render_error": "no XML"}, timeless):
            self.anchored("Security", good)
            self.records("Security", [event("Security", 1, 1102), lost, event("Security", 3, 1102)])
            self.run_sender("events")
            self.assertEqual((len(self.gaps(1)), self.gaps(2)), (1, []))
            self.assertEqual((self.sent("Security"), self.unreadable()), ([1, 3], [("Security", 2, "4719")]))
            self.tearDown()
            self.setUp()

    def test_only_wire_times_and_decimal_system_numbers_are_sent(self):
        first = event("Security", 1, 4719)
        self.anchored("Security", [first])
        records = [first]
        for n, suffix in enumerate(("+00:00", "+00:00", "z", "+99:99"), 2):
            xml = event("Security", n, 1102)["xml"].replace(rtime(n), rtime(n)[:-1] + suffix)
            records.append({"xml": xml.replace("<Level>4</Level>", "") if n == 3 else xml})
        records.append({"xml": event("Security", 6, 1102)["xml"].replace(">4</Level>", ">0x10</Level>")})
        records.append(event("Security", 7, 1102))
        self.records("Security", records)
        start = datetime.datetime.now(datetime.timezone.utc)
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [7])
        self.assertEqual(self.unreadable(), [("Security", r, "1102") for r in range(2, 7)])
        for gap in self.gaps(5)[:4]:
            self.assertTrue(gap["time"].endswith("Z"))
            self.assertGreaterEqual(datetime.datetime.fromisoformat(gap["time"]), start)
        self.assertEqual(self.gaps(5)[4]["time"], rtime(6))

    def test_singleton_size_includes_the_envelope_and_no_comma(self):
        records = [event("Security", 1, 4719)]
        self.anchored("Security", records)
        records.append({**event("Security", 2, 1102), "message": "m"})
        self.records("Security", records)
        self.run_sender("events")
        sample, = self.rx.events()
        length = len(json.dumps(sample, separators=(",", ":")))
        overhead = len(self.rx.requests[0][1]) - length
        self.rx.requests.clear()
        limit = 512 * 1024
        sizes = [511599, 511600, 511601, limit - overhead, limit - overhead + 1]
        for n, size in enumerate(sizes, 3):
            records.append({**event("Security", n, 1102), "message": "m" * (size - length + 1)})
        records.append(event("Security", 8, 1102, [("big", "x" * limit)]))
        self.records("Security", records)
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), list(range(3, 8)))
        self.assertEqual([len(d) for _, d, _ in self.rx.requests[:4]], [overhead + n for n in sizes[:4]])
        self.assertNotIn("message", self.rx.events()[-1])
        self.assertEqual(len(self.rejected()), 1)

    def test_an_event_missing_a_system_value_is_reported_and_not_sent_malformed(self):
        # kvakk refuses an event without one, and an ID read as 0 would pass
        # the record over in silence.
        self.anchored("Security", [event("Security", 1, 4719)])

        def without(record, part, **more):
            xml = event("Security", record, 1102)["xml"]
            self.assertIn(part, xml)
            return {"xml": xml.replace(part, ""), "record": record, "id": 1102, **more}
        self.records("Security", [
            event("Security", 1, 4719), event("Security", 2, 1102),
            without(3, f'<TimeCreated SystemTime="{rtime(3)}"/>'), without(4, "<Level>4</Level>"),
            without(5, "<EventID>1102</EventID>"), without(6, "<EventID>1102</EventID>", system_error=True),
            without(7, "<Channel>Security</Channel>"), without(8, "<EventRecordID>8</EventRecordID>"),
            without(9, f' Name="{PROVIDERS["Security"]}"'), without(10, "T00:00:10"),
            # The ID is in the XML alone, and the report still has it.
            without(11, "<Level>4</Level>", system_error=True),
            {"xml": event("Security", 12, 1102)["xml"].replace("<Level>4<", "<Level>-1<")},
            event("Security", 13, 1102)])
        self.run_sender("events")
        self.assertEqual(self.sent("Security"), [2, 13])
        self.assertEqual(self.unreadable(), [("Security", r, "" if r == 6 else "1102") for r in range(3, 13)])
        self.settled("Security", 13)

    def test_a_record_is_not_judged_without_the_logs_metadata(self):
        # Nothing then shows whether the channel holds the record: the
        # channel failed, and the anchor stays.
        self.anchored("Security", [event("Security", 1, 4719)])
        log = [event("Security", 1, 4719), {**event("Security", 2, 1102), "fetch_error": "The data is invalid"},
               event("Security", 3, 1102)]
        self.records("Security", log)
        self.scenario["channels"]["Security"]["no_metadata"] = True
        self.save()
        self.run_sender("events")
        self.assertEqual((len(self.gaps(2)), self.gaps(1), self.unreadable()), (1, [], []))
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 1)
        self.records("Security", log)
        self.run_sender("events")
        self.assertEqual((self.sent("Security"), self.unreadable()), ([3], [("Security", 2, "")]))

    def test_a_failure_that_passes_while_a_record_is_judged_reports_nothing(self):
        # Record 2 fails, the channel turns out to answer, and by then the
        # record does too.
        self.anchored("Security", [event("Security", 1, 4719)])
        os.remove(os.path.join(self.stub, "calls.log"))
        self.records("Security", [event("Security", 1, 4719), {**event("Security", 2, 1102), "fetch_error": "busy"}])
        self.scenario["holds"] = [{"kind": "range", "nth": 2}]
        self.save()
        p = self.start("events")
        self.wait_held("range", 2)
        self.scenario["holds"] = []
        self.records("Security", [event("Security", r, n) for r, n in ((1, 4719), (2, 1102))])
        self.release("range", 2)
        self.assertEqual(p.wait(60), 0, self.log())
        self.assertEqual((self.sent("Security"), self.unreadable()), ([2], []))
        self.settled("Security", 2)

    def test_a_channel_that_gives_no_record_is_a_failed_read(self):
        self.anchored("Security", [event("Security", 1, 4719)])
        read = self.read_state()["read"]["Security"]
        self.records("Security", [{**event("Security", r, 1102), "fetch_error": "The device is not ready"}
                                  for r in (1, 2, 3)])
        self.run_sender("events")
        gap, = self.gaps(2)
        self.assertEqual(gap["fields"], [["channel", "Security"], ["error", "The device is not ready"]])
        self.assertEqual((self.gaps(1), self.unreadable()), ([], []))
        state = self.read_state()
        self.assertEqual((state["anchors"]["Security"]["record"], state["read"]["Security"]), (1, read))

    def test_a_read_out_of_time_is_never_taken_for_a_bad_record(self):
        if not EXE:
            self.skipTest("only the compiled sender's reads have a bound")
        self.anchored("Security", [event("Security", 1, 4719)])
        self.records("Security", [event("Security", 1, 4719),
                                  {**event("Security", 2, 1102), "fetch_timeout": "timed out"},
                                  event("Security", 3, 1102)])
        self.run_sender("events")
        self.assertEqual((len(self.gaps(2)), self.unreadable()), (1, []))
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 1)

    def test_thousands_of_control_characters_fit_in_a_run(self):
        # As long a command line as Windows takes, in every record of a
        # backlog: a slice must commit well inside the task's time limit.
        first = event(SYSMON, 1, 5)
        self.anchored(SYSMON, [first])
        self.records(SYSMON, [first] + [self.process(r, "\x07" * 32000) for r in range(2, 102)])
        # Keep every post queued. A second pass can legitimately resend a
        # post whose answer was lost, but it must capture nothing new.
        self.rx.answer = lambda e, b: (503, b"")
        started = time.monotonic()
        self.run_sender("events")
        self.assertLess(time.monotonic() - started, 60, self.log())
        self.assertEqual(self.read_state()["anchors"][SYSMON]["record"], 101, self.log())
        queued = self.queued()
        records = []
        for name in queued:
            with open(os.path.join(self.state, "queue", name), "rb") as f:
                records.extend((e["channel"], e["record"]) for e in json.load(f)["events"])
        self.assertEqual(records, [(SYSMON, r) for r in range(2, 102)], self.log())
        self.run_sender("events")
        self.assertEqual(self.queued(), queued, self.log())
        self.assertIn(SYSMON, self.read_state()["read"])

    def test_either_sender_carries_on_from_the_other_ones_unreadable_anchor(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        reports = []
        for order in ((ps, exe), (exe, ps)):
            log = [event("Security", 1, 4719)]
            for cmd, batch in ((order[0], []),
                               (order[0], [{**event("Security", 2, 1102), "fetch_error": "The data is invalid"}]),
                               (order[1], [self.broken("Security", 3, 1102)]),
                               (order[0], [event("Security", 4, 1102, [("a", "\x07")])])):
                log += batch
                self.records("Security", log)
                p = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=180, check=False)
                self.assertEqual(p.returncode, 0, f"{p.stdout!r} {p.stderr!r} {self.log()!r}")
            self.assertEqual((self.gaps(1), self.gaps(2)), ([], []))
            self.assertEqual(self.sent("Security"), [1, 4])
            reports.append((self.unreadable(), [e["fields"] for e in self.rx.events() if e["record"] == 4]))
            self.tearDown()
            self.setUp()
        self.assertEqual(reports[0], reports[1])
        self.assertEqual(reports[0], ([("Security", 2, ""), ("Security", 3, "1102")], [[["a", "\u2407"]]]))


class ReadTimes(Base):
    def test_complete_pass_sets_read_and_heartbeat_carries_it(self):
        self.run_sender("events")
        before = self.read_state()["read"]["Security"]
        self.run_sender("periodic")
        hb = self.rx.bodies("heartbeat")[-1]
        self.assertEqual(hb["read"], {"Security": before})

    def test_full_slice_leaves_read_time(self):
        seeded = "2025-01-01T00:00:00.0000000Z"
        self.records("Security", [event("Security", r, 4688) for r in range(1, 2502)])
        self.write_state({"anchors": {"Security": {"record": 9000, "time": rtime(9000)}},
                          "counts": {}, "read": {"Security": seeded}})
        self.scenario["holds"] = [{"kind": "range", "nth": 2}]
        self.save()
        p = self.start("events")
        self.wait_held("range", 2)
        st = self.read_state()
        self.assertEqual(st["anchors"]["Security"]["record"], 2000, "the recovery read one full slice")
        self.assertEqual(st["read"]["Security"], seeded)
        self.assertEqual(p.returncode, None, "and the run goes on")
        self.release("range", 2)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        st = self.read_state()
        self.assertEqual(st["anchors"]["Security"]["record"], 2501)
        self.assertNotEqual(st["read"]["Security"], seeded)
        self.assertEqual(len(self.gaps(1)), 1)

    @waits(15)
    def test_run_budget_stops_after_a_full_slice_and_leaves_read_time(self):
        seeded = "2025-01-01T00:00:00.0000000Z"
        # Long enough that a run on a loaded machine starts the read in it.
        self.config(run_budget_seconds=15)
        self.records("Security", [event("Security", r, 4688) for r in range(1, 4502)])
        self.write_state({"anchors": {"Security": {"record": 1, "time": rtime(1)}},
                          "counts": {}, "read": {"Security": seeded}})
        self.scenario["holds"] = [{"kind": "range", "nth": 1}]
        self.save()
        p = self.start("events")
        self.wait_held("range", 1)
        time.sleep(15.5)
        self.release("range", 1)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        st = self.read_state()
        self.assertEqual(st["anchors"]["Security"]["record"], 2001, "the slice committed")
        self.assertEqual(len([c for c in self.calls() if c["kind"] == "range"]), 1, "no next slice")
        self.assertEqual(st["read"]["Security"], seeded)

    def test_failed_save_of_read_time_is_logged_not_a_gap(self):
        self.write_state({"anchors": {}, "counts": {}, "read": {}})
        self.scenario["holds"] = [{"kind": "newest", "nth": 1}]
        self.save()
        p = self.start("events")
        self.wait_held("newest", 1)
        os.remove(os.path.join(self.state, "state.json"))
        os.makedirs(os.path.join(self.state, "state.json", "in-the-way"))
        self.release("newest", 1)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        self.assertIn("read time not saved", self.log())
        self.assertEqual((self.gaps(2), self.queued()), ([], []))

    def test_heartbeat_leaves_read_out_while_capture_holds_the_lock(self):
        self.run_sender("events")
        self.assertIn("Security", self.read_state()["read"])
        self.scenario["holds"] = [{"kind": "newest", "nth": 1}]
        self.save()
        held = self.start("events")
        self.wait_held("newest", 1)
        self.scenario["holds"] = []
        self.save()
        periodic = self.start("periodic")
        deadline = time.monotonic() + 60
        while not self.rx.bodies("heartbeat") and time.monotonic() < deadline:
            time.sleep(0.05)
        hb, = self.rx.bodies("heartbeat")
        self.assertNotIn("read", hb)
        self.release("newest", 1)
        self.assertEqual(held.wait(timeout=120), 0, self.log())
        self.assertEqual(periodic.wait(timeout=120), 0, self.log())


class Turns(Base):
    """Every channel gets its turn, whatever the others have waiting."""

    channels = {"Security": [1102], "Application": [17147], SYSMON: [1], "System": [104]}
    ORDER = ["Security", SYSMON, "Application", "System"]

    def setUp(self):
        super().setUp()
        self.write_state({"anchors": {ch: {"record": 1, "time": rtime(1)} for ch in self.ORDER}, "read": {}})
        for ch in self.ORDER:
            self.fill(ch, 3)

    def fill(self, channel, last):
        """Records 1 to `last`, the last one an event to send."""
        recs = [event(channel, r, 9999) for r in range(1, last)]
        number = self.channels[channel][0]
        provider = "MSSQLSERVER" if channel == "Application" else "Microsoft-Windows-Eventlog" if channel == "System" else None
        fields = [("Image", "C:\\x\\MSBuild.exe")] if channel == SYSMON else ()
        self.records(channel, recs + [event(channel, last, number, fields, provider=provider)])

    def reads(self):
        """The channels whose slices were read since last asked, in order."""
        path = os.path.join(self.stub, "calls.log")
        got = [c["log"] for c in self.calls() if c["kind"] == "range"]
        if os.path.exists(path):
            os.remove(path)
        return got

    def test_at_260_seconds_only_the_first_turn_starts_and_the_queue_waits(self):
        env = self.env()
        env["KVAKK_STUB_AGED"] = "1"
        run = subprocess.run(sender_cmd("events"), env=env, cwd=self.state,
                             capture_output=True, text=True, timeout=180)
        self.assertEqual(run.returncode, 0, f"{run.stdout!r} {run.stderr!r} {self.log()!r}")
        self.assertEqual(self.reads(), ["Security"])
        state = self.read_state()
        self.assertEqual(state["turn"], "Security")
        self.assertEqual(state["anchors"]["Security"]["record"], 3)
        self.assertEqual(self.rx.requests, [])
        self.assertEqual(len(self.queued()), 1)
        self.run_sender("events")
        self.assertEqual(self.reads(), self.ORDER[1:] + ["Security"])
        self.assertEqual([e["channel"] for e in self.rx.events()], self.ORDER)

    def test_a_backlog_waits_behind_the_other_channels(self):
        self.fill("Security", 4500)
        self.run_sender("events")
        self.assertEqual(self.reads(), self.ORDER + ["Security"] * 2)
        self.assertEqual([e["channel"] for e in self.rx.events()], self.ORDER[1:] + ["Security"])
        state = self.read_state()
        self.assertEqual({ch: a["record"] for ch, a in state["anchors"].items()},
                         {"Security": 4500, SYSMON: 3, "Application": 3, "System": 3})
        self.assertEqual(set(state["read"]), set(self.ORDER))
        self.assertNotIn("turn", state)

    def test_a_run_killed_in_a_read_is_carried_on_with_the_next_channel(self):
        for nth, turn, after in ((2, SYSMON, ["Application", "System", "Security", SYSMON]),
                                 # The last turn of a round leaves nobody waiting.
                                 (4, None, self.ORDER)):
            p = self.held(nth)
            self.assertEqual(self.read_state().get("turn"), turn)
            p.kill()
            p.wait()
            self.scenario["holds"] = []
            self.save()
            self.reads()
            self.run_sender("events")
            self.assertEqual(self.reads(), after)
            self.assertNotIn("turn", self.read_state())

    def test_an_unknown_turn_begins_at_the_top(self):
        for turn in ("Gone/Operational", 5, None):
            state = self.read_state()
            state["turn"] = turn
            self.write_state(state)
            self.run_sender("events")
            self.assertEqual(self.reads(), self.ORDER)

    @waits(9)
    def test_a_run_cut_by_the_budget_is_carried_on_and_still_sends(self):
        # Three quarters of the budget are for reading: 9 of 12 seconds. The
        # hold ends in the last quarter.
        self.config(run_budget_seconds=12)
        p = self.held(1)
        time.sleep(9.5)
        self.go_on(p, 1)
        self.assertEqual(self.reads(), ["Security"])
        self.assertEqual(self.read_state()["turn"], "Security")
        self.assertEqual([e["channel"] for e in self.rx.events()], ["Security"], self.log())
        self.config()
        self.run_sender("events")
        self.assertEqual(self.reads(), self.ORDER[1:] + ["Security"])

    def test_what_is_queued_goes_out_before_the_capture(self):
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender("events")
        self.assertEqual(len(self.queued()), 4)
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.rx.requests.clear()
        p = self.held(1, "periodic")
        self.assertEqual([e for e, _, _ in self.rx.requests], ["heartbeat"] + ["events"] * 4)
        self.assertEqual(self.queued(), [])
        self.go_on(p, 1)

    def test_a_queue_that_cannot_be_sent_stops_no_capture(self):
        queue = os.path.join(self.state, "queue")
        os.makedirs(queue)
        with open(os.path.join(queue, "000000000001-events-x.json"), "w") as f:
            os.fchmod(f.fileno(), 0)
        self.run_sender("periodic", code=1)
        self.assertIn("queue not sent before the capture", self.log())
        self.assertEqual(self.reads(), self.ORDER)


class Stopped(Base):
    """What keeps channels from being read is told, whatever it is: a run that
    never comes to them, a state that cannot be used, a read that never
    returns."""

    channels = {"Security": [1102], "System": [104]}

    def setUp(self):
        super().setUp()
        self.write_state({"anchors": {ch: {"record": 1, "time": rtime(1)} for ch in self.channels}, "read": {}})
        for ch in self.channels:
            self.fill(ch, 2)

    def fill(self, channel, last):
        """Records 1 to `last`, all but the first events to send."""
        provider = "Microsoft-Windows-Eventlog" if channel == "System" else None
        self.records(channel, [event(channel, r, self.channels[channel][0], provider=provider)
                               for r in range(1, last + 1)])

    def unread(self):
        return [tuple(v for _, v in e["fields"]) for e in self.gaps(2)]

    def stopped(self):
        return [ch for ch, why in self.unread() if why.endswith("was never recorded as done")]

    def sent(self):
        return sorted((e["channel"], e["record"]) for e in self.rx.events() if e["channel"] != "kvakk-sender")

    def block(self, name):
        """A folder where the sender wants a file: it can neither be read nor
        written."""
        os.makedirs(os.path.join(self.state, name, "in-the-way"))

    def kill(self, p):
        p.kill()
        p.wait()
        self.scenario["holds"] = []
        self.save()

    @waits(15)
    def test_a_slow_heartbeat_takes_no_time_from_the_channels(self):
        # Defender fails at first, and its retry comes after the whole budget.
        self.config(run_budget_seconds=12, defender_retry_seconds=15)
        self.scenario["defender"] = {"error": "Invalid namespace"}
        self.save()
        self.run_sender()
        self.assertEqual(self.sent(), [("Security", 2), ("System", 2)])
        self.assertEqual(self.gaps(2), [])

    def test_a_state_unreadable_for_a_moment_is_read_the_next(self):
        import fcntl
        self.config(run_budget_seconds=1)
        path = os.path.join(self.state, "state.json")
        os.rename(path, path + ".kept")
        self.block("state.json")
        p = self.start("events")
        deadline = time.monotonic() + 60
        with open(os.path.join(self.state, "capture.lock"), "a+") as lock:
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    break
                fcntl.flock(lock, fcntl.LOCK_UN)
                self.assertLess(time.monotonic(), deadline, "the run takes the lock")
                time.sleep(0.02)
        time.sleep(0.3)
        shutil.rmtree(path)
        os.rename(path + ".kept", path)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        # The second try came after the budget's part for reading, and the
        # first turn is had all the same.
        self.assertIn(("Security", 2), self.sent())
        self.assertEqual(self.gaps(2), [])

    @waits(40)
    def test_a_state_that_cannot_be_used_is_told_for_every_channel(self):
        path = os.path.join(self.state, "state.json")
        with open(path, "rb") as f:
            good = f.read()
        anchor = '{"anchors":{"Security":%s},"read":{}}'
        texts = ["{", "[]", "null", '{"read":{}}', '{"anchors":null}', '{"anchors":[]}', anchor % 5,
                 anchor % "null", anchor % '{"record":1}', anchor % '{"record":1,"time":null}', anchor % '[1,""]']
        texts += [anchor % f'{{"record":{n},"time":""}}' for n in ("1.0", "1e0", '"1"', "true", "null", "-1", str(2 ** 63))]
        texts = [text.encode() for text in texts] + [(anchor % '{"record":1,"time":"?"}').encode().replace(b"?", b"\xff")]
        for n, text in enumerate(texts):
            with open(path, "wb") as f:
                f.write(text)
            self.rx.requests.clear()
            self.run_sender("periodic" if n == 0 else "events", code=1)
            self.assertEqual([ch for ch, _ in self.unread()], ["Security", "System"], text)
            self.assertTrue(all(why.startswith("state.json: ") for _, why in self.unread()), self.unread())
            self.assertEqual((self.sent(), self.queued()), ([], []), text)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), text, "left as it is")
        told = self.gaps(2)[0]["time"]
        with open(path, "wb") as f:
            f.write(good)
        self.run_sender("events")
        self.assertEqual(self.sent(), [("Security", 2), ("System", 2)])
        self.assertGreater(min(self.read_state()["read"].values()), told, "readable again")

    def test_a_lock_that_cannot_be_opened_is_told_for_every_channel(self):
        self.block("capture.lock")
        self.run_sender("events", code=1)
        self.assertEqual([ch for ch, _ in self.unread()], ["Security", "System"])
        self.assertTrue(all(why.startswith("capture.lock: ") for _, why in self.unread()), self.unread())

    def test_a_stopped_read_is_told_before_the_next_one_begins(self):
        # An older post that never goes must not keep the word back.
        self.rx.answer = lambda e, b: (503, b"") if e == "heartbeat" else stored(e, b["id"])
        self.run_sender()
        self.assertEqual(len(self.queued()), 1, "the heartbeat; the posts behind it went ahead")
        for ch in self.channels:
            self.fill(ch, 3)
        p = self.held(1)
        self.assertEqual(self.read_state()["reading"]["channel"], "Security")
        self.kill(p)
        self.rx.requests.clear()
        p = self.held(1)
        self.assertEqual(self.stopped(), ["Security"])
        self.assertEqual(self.read_state()["reading"]["channel"], "System", "each has its turn")
        self.kill(p)
        self.run_sender("events")
        self.assertEqual(self.stopped(), ["Security", "System"])
        self.assertEqual(self.sent(), [("Security", 3), ("System", 3)])
        self.assertNotIn("reading", self.read_state())
        self.run_sender("events")
        self.assertEqual(len(self.gaps(2)), 2, "told once")

    def test_the_note_of_a_turn_that_says_nothing_is_dropped(self):
        for reading in ({"channel": "Gone/Operational", "time": "2025-01-01T00:00:00.0000000Z"},
                        {"channel": "Security", "time": "yesterday"}, {"channel": 5}, "Security", None):
            state = self.read_state()
            state["reading"] = reading
            self.write_state(state)
            self.run_sender("events")
            self.assertNotIn("reading", self.read_state())
        self.assertEqual(self.gaps(2), [])

    def test_a_read_stopped_each_time_is_told_though_nothing_can_be_queued(self):
        self.channels = {"Security": [1102]}
        self.config()
        self.kill(self.held(1))
        self.block("queue.counter")
        p = self.held(1, "periodic")
        self.assertEqual(self.stopped(), ["Security"])
        self.kill(p)
        self.run_sender("events", code=1)
        self.assertEqual(self.stopped(), ["Security"] * 2)
        # What it read cannot be queued either, which is told the same way.
        self.assertEqual(len(self.unread()), 3)
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 1)

    def test_a_heartbeat_that_cannot_be_kept_stops_no_capture(self):
        self.block("queue.counter")
        self.rx.answer = lambda e, b: (503, b"") if e == "heartbeat" else stored(e, b["id"])
        self.run_sender(code=1)
        self.assertEqual([ch for ch, _ in self.unread()], ["Security", "System"])

    def test_either_sender_tells_of_a_read_the_other_one_was_stopped_in(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        for first, second in ((ps, exe), (exe, ps)):
            self.kill(self.held(1, cmd=first))
            self.assertEqual(self.start(cmd=second).wait(timeout=120), 0, self.log())
            self.assertEqual(self.stopped(), ["Security"])
            self.assertNotIn("reading", self.read_state())
            self.tearDown()
            self.setUp()

    def test_a_state_folder_that_takes_no_writes_is_told_before_any_read(self):
        self.run_sender("events")
        for ch in self.channels:
            self.fill(ch, 3)
        self.rx.requests.clear()
        before = self.read_state()
        os.chmod(self.state, 0o555)
        try:
            p = self.held(1)
            self.assertEqual([ch for ch, _ in self.unread()], ["Security", "System"])
            self.assertTrue(all("could not be saved before a read" in why for _, why in self.unread()))
            self.release("range", 1)
            self.assertEqual(p.wait(timeout=120), 1, self.log())
        finally:
            os.chmod(self.state, 0o755)
        # Reading went on, and each channel says what became of it.
        self.assertEqual([ch for ch, _ in self.unread()], ["Security", "System"] * 2)
        self.assertEqual(self.read_state(), before)
        self.scenario["holds"] = []
        self.save()
        self.run_sender("events")
        self.assertEqual(self.sent(), [("Security", 3), ("System", 3)])

    def test_a_state_that_cannot_be_saved_before_a_later_turn_is_told_before_it(self):
        self.run_sender("events")
        for ch in self.channels:
            self.fill(ch, 3)
        self.rx.requests.clear()
        p = self.held(1)
        self.scenario["holds"] = [{"kind": "range", "nth": 2}]
        self.save()
        os.chmod(self.state, 0o555)
        try:
            self.release("range", 1)
            self.wait_held("range", 2)
            unsaved = [ch for ch, why in self.unread() if "could not be saved before a read" in why]
            self.assertEqual(unsaved, ["Security", "System"])
            self.assertEqual([c["log"] for c in self.calls() if c["kind"] == "range"][-1], "System")
        finally:
            os.chmod(self.state, 0o755)
            self.kill(p)

    def test_what_stands_in_the_way_is_told_ahead_of_what_was_read(self):
        # The event is refused for now, and is first in the queue.
        self.rx.answer = lambda e, b: (stored(e, b["id"]) if b["events"][0]["channel"] == "kvakk-sender"
                                       else (503, b""))
        # toxml: System's newest 1, before-check 2, after-check 3, the record read 4,
        # the anchor's time 5.
        self.scenario["holds"] = [{"kind": "toxml", "nth": 5}]
        self.save()
        p = self.start("events")
        self.wait_held("toxml", 5)
        self.assertEqual(len(self.queued()), 1)
        os.remove(os.path.join(self.state, "state.json"))
        self.block("state.json")
        self.release("toxml", 5)
        self.assertEqual(p.wait(timeout=120), 1, self.log())
        unsaved = [ch for ch, why in self.unread() if "could not be saved before a read" in why]
        self.assertEqual(unsaved, ["Security", "System"])
        unusable = [ch for ch, why in self.unread() if why.startswith("state.json: ")]
        self.assertEqual(unusable, ["Security", "System"], "and nothing is read by the next capture")
        self.assertIn(("Security", 2), self.sent())

    def test_a_failed_read_resets_the_detector_before_it_is_told(self):
        import fcntl
        t = 1735689600000
        guid = "{11111111-2222-3333-4444-555555555555}"
        self.channels = {"System": [104], SYSMON: [1]}
        self.config()
        self.records(SYSMON, [event(SYSMON, 1, 1)])
        self.scenario["channels"]["System"] = {"error": "The RPC server is unavailable"}
        self.save()
        self.write_state({
            "anchors": {ch: {"record": 1, "time": rtime(1)} for ch in self.channels}, "read": {},
            "activity": {"version": 3, "settings": {"files": 500, "notes": 20, "minutes": 10}, "watermark": t,
                         "processes": {guid: {"newest": t, "files": [[t, t]], "burst": None, "notes": [],
                                              "notes_burst": None}}}})
        with open(os.path.join(self.state, "queue.lock"), "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            p = self.start("events")
            deadline = time.monotonic() + 25
            while self.read_state()["activity"]["processes"]:
                self.assertLess(time.monotonic(), deadline, "reset while the report waits")
                time.sleep(0.02)
            self.assertEqual(self.read_state()["reading"]["channel"], "System")
            self.assertEqual(self.queued(), [])
            self.kill(p)
        self.run_sender("events")
        self.assertEqual(self.unread()[1:], [("System", "The RPC server is unavailable")])
        self.assertEqual(self.stopped(), ["System"], "the report the crash cost")


class Anchored(Base):
    """A channel with an anchor, over a log that differs from what the anchor
    lets expect."""

    ANCHOR = 1

    def setUp(self):
        super().setUp()
        self.anchor = {"record": self.ANCHOR, "time": rtime(self.ANCHOR)}
        self.write_state({"anchors": {"Security": self.anchor}, "read": {}})

    def log_of(self, *numbers, **extra):
        return [{**event("Security", r, 1102), **extra} for r in numbers]

    def moved(self, kind, nth, before, after):
        """A capture of `before` whose log becomes `after` as call `nth` of
        `kind` starts."""
        self.records("Security", before)
        self.scenario["holds"] = [{"kind": kind, "nth": nth}]
        self.save()
        p = self.start("events")
        self.wait_held(kind, nth)
        self.scenario["holds"] = []
        self.records("Security", after)
        self.release(kind, nth)
        self.assertEqual(p.wait(timeout=120), 0, self.log())

    def sent(self):
        return [e["record"] for e in self.rx.events() if e["channel"] == "Security"]

    def oldest(self):
        return [dict(e["fields"])["oldest"] for e in self.gaps(1)]


class Recovery(Anchored):
    """A channel read again after a gap, on a log that goes on wrapping."""

    def test_a_slice_stands_though_its_first_record_is_overwritten(self):
        # Marks: the anchor, gone, then the newest after the read.
        self.moved("mark", 2, self.log_of(*range(5, 10)), self.log_of(*range(7, 12)))
        self.assertEqual(self.sent()[:5], [5, 6, 7, 8, 9])
        self.assertEqual((self.oldest(), self.gaps(2)), (["5"], []))
        self.run_sender("events")
        self.assertEqual(sorted(self.sent()), list(range(5, 12)))
        self.assertEqual(self.oldest(), ["5"])

    def test_reading_goes_on_from_the_oldest_record_left(self):
        self.moved("range", 1, self.log_of(*range(5, 10)), self.log_of(*range(7, 12)))
        self.assertEqual((self.sent(), self.oldest(), self.gaps(2)), ([7, 8, 9, 10, 11], ["5"], []))
        self.assertIn("Security", self.read_state()["read"])

    def test_records_lost_only_during_the_recovery_are_a_gap(self):
        # Record 2 follows the anchor, so nothing was lost before the read.
        self.moved("range", 1, self.log_of(*range(2, 6)), self.log_of(*range(4, 8)))
        self.assertEqual((self.sent(), self.oldest()), ([4, 5, 6, 7], ["4"]))

    def test_records_lost_past_the_newest_sampled_are_a_gap_at_once(self):
        self.moved("range", 1, self.log_of(2, 3), self.log_of(8, 9))
        self.assertEqual((self.sent(), self.oldest()), ([], ["8"]))
        self.assertEqual(self.read_state()["anchors"]["Security"], self.anchor)
        self.run_sender("events")
        self.assertEqual(self.sent(), [8, 9])

    def test_no_record_lost_is_no_gap(self):
        self.records("Security", self.log_of(2, 3))
        self.run_sender("events")
        self.assertEqual((self.sent(), self.oldest()), ([2, 3], []))

    def test_a_log_cleared_during_the_recovery_keeps_nothing_of_it(self):
        # Refilled past the newest number of before, by other records.
        new = [event("Security", r, 1102, shift=500) for r in range(1, 12)]
        for kind, nth in (("range", 1), ("mark", 2)):
            self.moved(kind, nth, self.log_of(*range(5, 10)), new)
            self.assertEqual((self.sent(), self.oldest()), ([], ["5"]))
            self.assertEqual(self.read_state()["anchors"]["Security"], self.anchor)
            self.run_sender("events")
            self.assertEqual((self.sent(), self.oldest()), (list(range(1, 12)), ["5", "1"]))
            self.tearDown()
            self.setUp()

    def test_a_newest_record_of_unknown_time_does_not_vouch_for_a_slice(self):
        # Its number is there after the clear too; the first record's time
        # tells the logs apart.
        lost = {"render_error": "no XML"}
        old = self.log_of(5, 6) + self.log_of(7, **lost)
        new = [event("Security", r, 1102, shift=500) for r in range(1, 9)]
        self.moved("mark", 2, old, new)
        self.assertEqual((self.sent(), self.oldest()), ([], ["5"]))
        self.run_sender("events")
        self.assertEqual(self.sent(), list(range(1, 9)))

    def test_a_newest_record_of_unknown_time_stops_no_recovery(self):
        self.records("Security", self.log_of(5, 6) + self.log_of(7, render_error="no XML"))
        self.run_sender("events")
        self.assertEqual((self.sent(), self.oldest()), ([5, 6], ["5"]))
        self.assertEqual(self.read_state()["anchors"]["Security"], {"record": 7, "time": ""})

    def test_a_gap_seen_as_the_read_breaks_is_reported_from_that_sight(self):
        # Record 2 follows the anchor and is gone when asked for by itself.
        before = self.log_of(2, fetch_error="The data is invalid") + self.log_of(3, 4)
        self.moved("mark", 2, before, self.log_of(8, 9))
        self.assertEqual((self.sent(), self.oldest(), self.gaps(2)), ([], ["8"], []))
        kinds = [c["kind"] for c in self.calls()]
        after = kinds[[i for i, k in enumerate(kinds) if k == "mark"][1]:]
        self.assertEqual(after.count("oldest"), 1, "what the first look shows is not asked for again")

    def test_a_first_record_gone_when_asked_for_is_no_failed_read(self):
        # The read breaks at record 5, and by the time it is asked for by
        # itself the log has wrapped past it.
        before = self.log_of(5, fetch_error="The data is invalid") + self.log_of(6, 7, 8)
        self.moved("mark", 2, before, self.log_of(*range(6, 10)))
        self.assertEqual((self.sent(), self.oldest(), self.gaps(2)), ([6, 7, 8, 9], ["5"], []))


class LostTail(Base):
    """A log that lost its last records to an unclean stop (kvakk#71): known
    again by an earlier anchor, read again from there, and told of with what
    System shows of the stop. Record n of Security is from minute n, and its
    anchor from before the stop, record 20, is gone."""

    channels = {"Security": [1102]}
    PLAIN = ["channel", "anchor record", "anchor time", "oldest", "newest"]

    @staticmethod
    def at(minute):
        return rtime(0, 60 * minute)

    def mark(self, record, minute=None):
        return {"record": record, "time": self.at(record if minute is None else minute)}

    def security(self, *numbers, minute=lambda n: n):
        return [event("Security", n, 1102, shift=60 * minute(n) - n) for n in numbers]

    @staticmethod
    def system(*records):
        """System records as (minute, what), numbered from 1."""
        known = {"boot": ("Microsoft-Windows-Kernel-General", 12), "unclean": ("Microsoft-Windows-Kernel-Power", 41),
                 "other": ("Microsoft-Windows-Kernel-General", 13), "bugcheck": ("Other", 41)}
        return [event("System", n, known[what][1], provider=known[what][0], shift=60 * minute - n)
                for n, (minute, what) in enumerate(records, 1)]

    STOPPED = ((1, "boot"), (17, "other"), (19, "other"), (21, "other"), (30, "boot"), (31, "unclean"), (32, "other"))

    def setUp(self):
        super().setUp()
        self.write_state({
            "anchors": {"Security": self.mark(20)}, "read": {"Security": "2025-01-01T00:20:30.0000000Z"},
            "marks": {"Security": [self.mark(5), self.mark(10), self.mark(15)]},
            "system_marks": {"Security": [self.mark(2, 17), self.mark(3, 19)]}})
        self.records("System", self.system(*self.STOPPED))
        self.records("Security", self.cut())

    def cut(self):
        """Records 1 to 12 are left, and the log went on after the boot."""
        return self.security(*range(1, 13)) + self.security(13, 14, minute=lambda n: n + 20)

    def told(self):
        return [dict(e["fields"]) for e in self.gaps(1)]

    def sent(self):
        return [e["record"] for e in self.rx.events() if e["channel"] == "Security"]

    def again(self):
        self.tearDown()
        self.setUp()

    def expected(self, **changes):
        return {"channel": "Security", "anchor record": "20", "anchor time": self.at(20), "oldest": "1", "newest": "14",
                "survived record": "12", "survived time": self.at(12), "resumed": self.at(33),
                "read": "2025-01-01T00:20:30.0000000Z", "alive": self.at(21), "boot": self.at(30),
                "unclean stop": self.at(31), "next boot": "", "last alive": "",
                **{k.replace("_", " "): v for k, v in changes.items()}}

    def test_a_lost_tail_is_told_with_its_stop_and_read_from_the_last_anchor_left(self):
        self.run_sender("events")
        self.assertEqual(self.told(), [self.expected()])
        self.assertEqual(self.sent(), [10, 11, 12, 13, 14])
        state = self.read_state()
        self.assertEqual(state["anchors"]["Security"], self.mark(14, 34))
        self.assertEqual(state["marks"]["Security"], [self.mark(5), self.mark(10)], "15 is of what was lost")
        self.assertEqual(state["system_marks"]["Security"][-1], self.mark(7, 32))
        self.records("Security", self.cut() + self.security(15, minute=lambda n: n + 20))
        self.run_sender("events")
        self.assertEqual((self.sent()[5:], len(self.told()), self.gaps(2)), ([15], 1, []))

    def test_a_log_that_has_had_nothing_since_is_told_so(self):
        self.records("Security", self.security(*range(1, 13)))
        self.run_sender("events")
        self.assertEqual(self.told(), [self.expected(newest="12", resumed="")])
        self.assertEqual(self.sent(), [10, 11, 12])

    def test_later_boots_are_told_of(self):
        self.records("System", self.system(*self.STOPPED, (40, "other"), (50, "boot"), (55, "other"), (60, "boot")))
        self.run_sender("events")
        self.assertEqual(self.told(), [self.expected(next_boot=self.at(50), last_alive=self.at(55))])

    def test_a_stop_that_does_not_show_leaves_a_plain_gap_read_from_the_same_place(self):
        clean = ((1, "boot"), (17, "other"), (19, "other"), (21, "other"), (30, "boot"), (31, "bugcheck"))
        state = self.read_state()
        cases = {
            "no unclean stop": lambda: self.records("System", self.system(*clean)),
            "a later one": lambda: self.records("System", self.system(*clean, (50, "boot"), (51, "unclean"))),
            "no boot": lambda: self.records("System", self.system(*self.STOPPED[:4])),
            "System was cleared": lambda: self.records("System", self.system((40, "other"), (41, "boot"), (42, "unclean"))),
            "System cannot be read": lambda: self.scenario["channels"].update(System={"error": "The RPC server is unavailable"}),
            "no mark of System": lambda: self.write_state({**state, "system_marks": {}}),
            "marks that are none": lambda: self.write_state({**state, "system_marks": {"Security": [self.mark(3, 19), 5]}}),
            "never read through": lambda: self.write_state({**state, "read": {}}),
        }
        for name, change in cases.items():
            change()
            self.save()
            self.run_sender("events")
            self.assertEqual([list(f) for f in self.told()], [self.PLAIN], name)
            self.assertEqual((self.sent(), self.gaps(2)), ([10, 11, 12, 13, 14], []), name)
            self.again()

    def test_a_cut_that_is_unclear_leaves_a_plain_gap(self):
        gone = self.security(*range(1, 13)) + self.security(14, 15, minute=lambda n: n + 20)
        self.records("Security", gone)
        self.run_sender("events")
        self.assertEqual([list(f) for f in self.told()], [self.PLAIN])
        self.assertEqual(self.sent(), [10, 11, 12], "and up to the missing number")

    def test_a_record_that_gives_no_number_shows_no_cut(self):
        # Record 13 may be missing: the one read as it does not say.
        unsaid = event("Security", 14, 1102, shift=60 * 34 - 14)
        unsaid["xml"] = unsaid["xml"].replace("<EventRecordID>14</EventRecordID>", "")
        self.records("Security", self.security(*range(1, 13)) + [{**unsaid, "record": 14, "id": 1102, "system_error": True}])
        self.run_sender("events")
        self.assertEqual([list(f) for f in self.told()], [self.PLAIN])

    def test_another_log_is_read_from_its_oldest_record(self):
        state = self.read_state()
        cases = {
            "cleared": lambda: self.records("Security", self.security(*range(1, 18), minute=lambda n: n + 40)),
            "wrapped past every mark": lambda: self.records("Security", self.security(*range(25, 28))),
            "no marks": lambda: self.write_state({k: v for k, v in state.items() if k != "marks"}),
        }
        for name, change in cases.items():
            change()
            self.run_sender("events")
            self.assertEqual([list(f) for f in self.told()], [self.PLAIN], name)
            self.assertEqual(self.sent()[0], int(self.told()[0]["oldest"]), name)
            self.assertNotIn("marks", self.read_state(), name)
            self.again()

    def test_a_log_that_wraps_past_the_mark_is_a_plain_gap_too(self):
        # Range 1 looks for the cut, range 2 reads again from the mark. The log
        # may wrap to the very record after the anchor's number.
        for newest, left in ((14, range(13, 18)), (22, range(21, 25))):
            self.records("Security", self.security(*range(1, 13)) + self.security(*range(13, newest + 1), minute=lambda n: n + 20))
            self.scenario["holds"] = [{"kind": "range", "nth": 2}]
            self.save()
            p = self.start("events")
            self.wait_held("range", 2)
            self.scenario["holds"] = []
            self.records("Security", self.security(*left, minute=lambda n: n + 20))
            self.release("range", 2)
            self.assertEqual(p.wait(timeout=120), 0, self.log())
            first, second = self.told()
            self.assertEqual(first, self.expected(newest=str(newest)))
            self.assertEqual((list(second), second["oldest"]), (self.PLAIN, str(left[0])))
            self.assertEqual(self.sent(), list(left))
            self.again()

    def test_a_log_that_wraps_past_its_sampled_end_is_a_plain_gap_too(self):
        # Held once it was read again from the mark, at the look whether the
        # newest record sampled is still there: marks 1 to 4 are the anchor,
        # 15, 10 and the one of System.
        self.scenario["holds"] = [{"kind": "mark", "nth": 5}]
        self.save()
        p = self.start("events")
        self.wait_held("mark", 5)
        self.assertEqual(self.told(), [], "nothing is sent before the capture ends")
        self.scenario["holds"] = []
        self.records("Security", self.security(*range(21, 25), minute=lambda n: n + 20))
        self.release("mark", 5)
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        first, second = self.told()
        self.assertEqual(first, self.expected())
        self.assertEqual((list(second), second["oldest"], self.sent()), (self.PLAIN, "21", []))
        # The log now goes on right after the anchor's number: no gap by itself.
        self.run_sender("events")
        self.assertEqual((len(self.told()), self.sent()), (2, [21, 22, 23, 24]))

    def test_marks_are_kept_apart_and_only_the_latest_of_them(self):
        self.write_state({"anchors": {"Security": self.mark(10)}, "read": {},
                          "marks": {"Security": [self.mark(n) for n in range(2, 10)]}})
        for last in (11, 12, 13):
            # Record 12 is a second after 11.
            self.records("Security", [event("Security", n, 1102, shift=60 * min(n, 11) - n + max(n - 11, 0))
                                      for n in range(1, last + 1)])
            self.run_sender("events")
        state = self.read_state()
        self.assertEqual([m["record"] for m in state["marks"]["Security"]], list(range(4, 12)))
        self.assertEqual((state["anchors"]["Security"]["record"], self.told()), (13, []))
        self.assertEqual(state["system_marks"]["Security"], [self.mark(7, 32)])

    def test_a_failed_read_moves_no_mark_of_system(self):
        before = self.read_state()["system_marks"]
        self.scenario["channels"]["Security"]["error"] = "The RPC server is unavailable"
        self.save()
        self.run_sender("events")
        self.assertEqual((len(self.gaps(2)), self.read_state()["system_marks"]), (1, before))

    def test_a_system_log_that_cannot_be_read_stops_no_other(self):
        self.records("Security", self.security(*range(1, 22)))
        self.scenario["channels"]["System"] = {"error": "The RPC server is unavailable"}
        self.save()
        self.run_sender("events")
        self.assertEqual((self.sent(), self.gaps(2), self.told()), ([21], [], []))
        self.assertIn("no System record to know a later stop by", self.log())

    def test_a_first_look_at_system_that_never_returns_is_told(self):
        self.scenario["holds"] = [{"kind": "find", "nth": 1}]
        self.save()
        p = self.start("events")
        self.wait_held("find", 1)
        p.kill()
        p.wait()
        self.scenario["holds"] = []
        self.save()
        self.run_sender("events")
        self.assertIn("was never recorded as done", dict(self.gaps(2)[0]["fields"])["error"])

    def test_either_sender_knows_the_log_by_the_other_ones_marks(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        for first, second in ((ps, exe), (exe, ps)):
            self.write_state({"anchors": {"Security": self.mark(10)}, "read": {}})
            self.records("System", self.system(*self.STOPPED[:3]))
            self.records("Security", self.security(*range(1, 21)))
            self.assertEqual(self.start("events", cmd=first).wait(timeout=120), 0, self.log())
            read = self.read_state()["read"]["Security"]
            self.records("System", self.system(*self.STOPPED))
            self.records("Security", self.cut())
            self.assertEqual(self.start("events", cmd=second).wait(timeout=120), 0, self.log())
            self.assertEqual(self.told(), [self.expected(read=read)])
            self.assertEqual(self.sent(), [*range(11, 21), *range(10, 15)])
            self.again()


class MissingNumbers(Anchored):
    """Numbers the log goes on without, and results that go stale: neither
    stops a channel in silence, and no guess is made of what they hide."""

    ANCHOR = 2

    def run_on(self, *numbers):
        self.records("Security", self.log_of(*numbers))
        self.run_sender("events")

    def later(self):
        """The first look at the missing numbers was two minutes ago."""
        state = self.read_state()
        t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=2)
        state["looks"]["Security"]["time"] = t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
        self.write_state(state)

    def failed(self):
        return [dict(e["fields"])["error"] for e in self.gaps(2)]

    def passed(self):
        fields = [dict(e["fields"]) for e in self.gaps(5)]
        return [(f["record"], f["event"], f["error"]) for f in fields]

    def looks(self):
        return self.read_state().get("looks", {}).get("Security", {}).get("missing")

    def test_numbers_still_missing_later_are_reported_once_and_passed(self):
        three = "record 3 is not in the log, which goes on at record 4"
        for n in (1, 2):    # the second too soon after the first
            self.run_on(1, 2, 4, 5, 9)
            self.assertEqual((self.sent(), self.failed(), self.passed()), ([], [three] * n, []))
            state = self.read_state()
            self.assertEqual((state["anchors"]["Security"], state["read"]), (self.anchor, {}))
            self.assertEqual(self.looks(), [[3, 3], [6, 8]])
        self.later()
        self.run_sender("events")
        self.assertEqual(self.sent(), [4, 5, 9])
        self.assertEqual(self.passed(), [
            ("3", "", three), ("6", "", "records 6 to 8 are not in the log, which goes on at record 9")])
        state = self.read_state()
        self.assertEqual((state["anchors"]["Security"]["record"], self.looks(), "Security" in state["read"]),
                         (9, None, True))
        before = len(self.rx.events())
        self.run_sender("events")
        self.assertEqual((self.rx.events()[before:], self.oldest()), ([], []))

    def test_a_record_that_shows_late_is_read(self):
        self.run_on(2, 4)
        self.later()
        self.run_on(2, 3, 4)
        self.assertEqual((self.sent(), self.passed(), self.looks()), ([3, 4], [], None))

    def test_what_precedes_the_missing_number_is_sent_at_once(self):
        self.run_on(2, 3, 5)
        self.assertEqual((self.sent(), len(self.failed())), ([3], 1))
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 3)

    def test_only_numbers_missing_at_both_looks_are_passed(self):
        self.run_on(2, 4, 5, 6)
        self.later()
        self.run_on(2, 4, 6)
        self.assertEqual((self.sent(), [r for r, _, _ in self.passed()], self.looks()), ([4], ["3"], [[5, 5]]))
        self.later()
        # The run of missing numbers grew: looked at afresh.
        self.run_on(2, 4, 7)
        self.assertEqual((self.sent(), self.looks()), ([4], [[5, 6]]))

    def test_a_look_yet_to_come_starts_over(self):
        self.run_on(2, 4)
        state = self.read_state()
        state["looks"]["Security"]["time"] = "2999-01-01T00:00:00.0000000Z"
        self.write_state(state)
        self.run_sender("events")
        self.assertEqual((self.sent(), len(self.failed())), ([], 2))
        self.later()
        self.run_sender("events")
        self.assertEqual(self.sent(), [4])

    def test_a_look_that_is_none_starts_over(self):
        for look in (5, {"time": "x", "missing": [[3, 3]]}, {"time": rtime(1), "missing": [3]}, {"missing": [[3, 3]]}):
            state = self.read_state()
            state["looks"] = {"Security": look}
            self.write_state(state)
            self.run_on(2, 4)
            self.assertEqual((self.sent(), self.looks()), ([], [[3, 3]]))

    def test_a_cleared_log_is_looked_at_afresh(self):
        def diagnostics():
            # A missing report may still be queued, or the sender may never
            # have taken the next look. Tear-down removes the state folder.
            queue = {}
            for name in self.queued():
                with open(os.path.join(self.state, "queue", name), "rb") as post:
                    queue[name] = post.read()
            return f"sender.log: {self.log()!r}\nqueue: {queue!r}\nstate.json: {self.read_state()!r}"

        self.run_on(2, 4)
        self.later()
        self.records("Security", [event("Security", r, 1102, shift=500) for r in (1, 2, 4)])
        self.run_sender("events")
        self.assertEqual((self.sent(), self.oldest(), self.passed(), len(self.failed())),
                         ([1, 2], ["1"], [], 2), diagnostics())
        # The same after a clear that a run finds the log empty by.
        self.later()
        self.run_on()
        self.run_on(1, 2, 4)
        self.assertEqual((self.sent(), self.passed(), len(self.failed())), ([1, 2] * 2, [], 3), diagnostics())

    def test_a_log_that_wrapped_to_the_record_after_the_anchor_is_read_past_a_missing_one(self):
        self.write_state({"anchors": {"Security": {"record": 1, "time": rtime(1)}}, "read": {}})
        self.run_on(2, 4)
        self.assertEqual((self.sent(), len(self.failed()), self.oldest()), ([2], 1, []))
        self.later()
        self.run_sender("events")
        self.assertEqual((self.sent(), len(self.passed()), self.oldest()), ([2, 4], 1, []))

    def test_a_first_read_looks_twice_at_a_missing_number_too(self):
        now = datetime.datetime.now(datetime.timezone.utc)

        def log(*numbers):
            return [{"xml": event("Security", r, 1102)["xml"].replace(rtime(r), now.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z")}
                    for r in numbers]
        self.write_state({"anchors": {}, "read": {}})
        # Record 3 is before the first recent one seen, and recent.
        self.records("Security", self.log_of(1, 2) + log(4, 5))
        self.run_sender("events")
        self.assertEqual((self.sent(), len(self.failed()), self.looks()), ([], 1, [[3, 3]]))
        self.records("Security", self.log_of(1, 2) + log(3, 4, 6))
        self.run_sender("events")
        self.assertEqual((self.sent(), self.looks()), ([3, 4], [[5, 5]]))

    def test_a_record_gone_as_it_is_asked_for_is_a_missing_number(self):
        before = self.log_of(2) + self.log_of(3, fetch_error="The data is invalid") + self.log_of(4)
        self.moved("mark", 2, before, self.log_of(2, 4))
        self.assertEqual((self.sent(), self.oldest(), self.looks()), ([], [], [[3, 3]]))

    def test_a_bad_record_behind_missing_numbers_is_told_from_a_missing_one(self):
        # By a count of its records the log would end at number 5.
        self.write_state({"anchors": {"Security": {"record": 10, "time": rtime(10)}}, "read": {}})
        self.records("Security", self.log_of(2, 10) + self.log_of(11, fetch_error="The data is invalid") + self.log_of(12))
        self.run_sender("events")
        self.assertEqual((self.sent(), self.passed(), self.failed()), ([12], [("11", "", "The data is invalid")], []))

    def test_numbers_that_run_backwards_are_a_failed_read(self):
        for log, error in (((3, 2), "nothing follows record 3, which is not the newest"),
                           ((3, 5, 6, 5), "the record numbers run backwards: 5 where 7 or a later one was due")):
            self.write_state({"anchors": {"Security": {"record": 3, "time": rtime(3)}}, "read": {}})
            self.run_on(*log)
            self.run_sender("events")
            self.assertEqual((self.sent(), self.failed(), self.oldest()), ([], [error] * 2, []))
            self.assertEqual(self.read_state()["read"], {})
            self.tearDown()
            self.setUp()

    def stale(self, kinds, *recs):
        self.records("Security", list(recs))
        self.scenario["channels"]["Security"]["stale"] = kinds
        self.save()
        self.run_sender("events")

    def test_a_first_read_whose_query_goes_stale_does_not_make_a_log_empty(self):
        for kind in ("newest", "oldest", "range"):
            self.write_state({"anchors": {}, "read": {}})
            self.stale({kind: True}, *self.log_of(1, 2, 3))
            state = self.read_state()
            self.assertEqual((state["read"], state["anchors"], "Security" in state["starts"]), ({}, {}, True), kind)
            self.assertEqual((len(self.failed()), self.sent()), (1, []), kind)
            self.run_on(1, 2, 3)
            self.assertEqual(self.sent(), [3], "none of what was there before")
            self.tearDown()
            self.setUp()

    def test_a_stale_query_is_no_gap_and_clears_no_anchor(self):
        # The last with an anchor that is gone.
        for kinds, log in (({"mark": True}, (2, 3)), ({"range": True}, (2, 3)), ({"newest": True, "oldest": True}, ())):
            self.stale(kinds, *self.log_of(*log))
            state = self.read_state()
            self.assertEqual((state["anchors"]["Security"], state["read"]), (self.anchor, {}), kinds)
            self.assertEqual((len(self.gaps(1)), len(self.failed()), self.sent()), (0, 1, []), kinds)
            self.tearDown()
            self.setUp()

    def test_results_stale_once_are_asked_for_again(self):
        for kind in ("mark", "range", "newest", "oldest"):
            anchor = {"record": 1, "time": rtime(1)} if kind == "oldest" else self.anchor
            self.write_state({"anchors": {"Security": anchor}, "read": {}})
            self.stale({kind: [1]}, *(self.log_of(2) if kind == "newest" else self.log_of(2, 3)))
            want = {"newest": [], "oldest": [2, 3]}.get(kind, [3])
            self.assertEqual((self.sent(), self.failed(), self.oldest()), (want, [], []), kind)
            self.assertIn("Security", self.read_state()["read"])
            self.tearDown()
            self.setUp()

    def test_a_record_whose_query_goes_stale_is_not_a_bad_one(self):
        # Asked for by itself after the read broke there, or once more after
        # an error of its own.
        log = self.log_of(2) + self.log_of(3, fetch_error="The data is invalid") + self.log_of(4)
        for first in (2, 3):
            self.stale({"mark": list(range(first, 12))}, *log)
            self.assertEqual((len(self.failed()), self.passed(), self.oldest(), self.sent()), (1, [], [], []))
            self.assertEqual(self.read_state()["anchors"]["Security"], self.anchor)
            self.tearDown()
            self.setUp()

    def test_either_sender_takes_the_second_look_of_the_other_ones_first(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        for first, second in ((ps, exe), (exe, ps)):
            for cmd, log in ((first, (2, 4, 5, 9, 10)), (second, (2, 4, 5, 10))):
                self.records("Security", self.log_of(*log))
                p = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=180, check=False)
                self.assertEqual(p.returncode, 0, f"{p.stdout!r} {p.stderr!r} {self.log()!r}")
                if cmd is first:
                    self.assertEqual((self.looks(), self.sent()), ([[3, 3], [6, 8]], []))
                    self.later()
            # The run from 6 on has grown since.
            self.assertEqual((self.sent(), [r for r, _, _ in self.passed()], self.looks()), ([4, 5], ["3"], [[6, 9]]))
            self.tearDown()
            self.setUp()

    def test_results_stale_part_way_keep_what_came_before(self):
        self.records("Security", self.log_of(2, 3) + self.log_of(4, goes_stale=True) + self.log_of(5))
        self.run_sender("events")
        self.assertEqual((self.sent(), len(self.failed()), self.passed(), self.oldest()), ([3], 1, [], []))
        self.assertEqual(self.read_state()["read"], {})


class Sysmon(Base):
    channels = {SYSMON: [1, 11]}

    def test_process_and_file_selection_and_file_report(self):
        self.records(SYSMON, [event(SYSMON, 1, 5)])
        self.run_sender("events")
        guid = "{11111111-2222-3333-4444-555555555555}"
        recs = [event(SYSMON, 2, 1, [("Image", "C:\\x\\MSBuild.exe"), ("ParentImage", "C:\\x\\explorer.exe")]),
                event(SYSMON, 3, 1, [("Image", "C:\\x\\cmd.exe"), ("ParentImage", "C:\\x\\w3wp.exe")]),
                event(SYSMON, 4, 1, [("Image", "C:\\x\\cmd.exe"), ("ParentImage", "C:\\x\\explorer.exe")]),
                event(SYSMON, 5, 11, [("ProcessGuid", guid), ("TargetFilename", "C:\\d\\a.sorry")])]
        recs += [event(SYSMON, r, 11, [("ProcessGuid", guid), ("Image", "C:\\x\\enc.exe"),
                                       ("UtcTime", "2025-01-01 00:00:01.000"), ("TargetFilename", f"C:\\d\\f{r}.txt")])
                 for r in range(6, 6 + 499)]
        self.records(SYSMON, [event(SYSMON, 1, 5)] + recs)
        self.run_sender("events")
        got = self.rx.events()
        self.assertEqual([(e["id"], e["record"]) for e in got if e["channel"] == SYSMON],
                         [(1, 2), (1, 3), (11, 5)])
        report, = [e for e in got if e["channel"] == "kvakk-sender"]
        self.assertEqual(report["id"], 3)
        fields = dict(report["fields"])
        self.assertEqual((fields["count"], fields["threshold"], fields["minutes"]), ("500", "500", "10"))
        # The first record has no UtcTime: its record time, 4 s later, is
        # within the tolerance and counted at the process's latest.
        self.assertEqual(fields["first"], "2025-01-01T00:00:01.000Z")
        activity = self.read_state()["activity"]
        self.assertEqual(len(activity["processes"][guid]["files"]), 500)
        self.assertEqual(activity["processes"][guid]["burst"]["count"], 500)

    # kvakk#26: counted per process within a sliding window.

    def file(self, record, guid, at, target=None, image="C:\\x\\w.exe"):
        """A Sysmon 11 by process `guid` at `at` seconds past 2025-01-01."""
        t = datetime.datetime(2025, 1, 1) + datetime.timedelta(seconds=at)
        utc = t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}"
        return event(SYSMON, record, 11, [("ProcessGuid", "{%s}" % guid), ("Image", image), ("UtcTime", utc),
                                          ("TargetFilename", target or f"C:\\d\\f{record}.txt")])

    def capture(self, batches):
        """Each batch of records appended to the channel and captured by its
        own run; the file activity reports, as (reason, count, guid, first,
        record)."""
        recs = [event(SYSMON, 1, 5)]
        self.records(SYSMON, recs)
        self.run_sender("events")
        for batch in batches:
            recs = recs + batch
            self.records(SYSMON, recs)
            self.run_sender("events")
        out = []
        for e in self.rx.events():
            if e["channel"] == "kvakk-sender" and e["id"] == 3:
                f = dict(e["fields"])
                out.append((f["reason"], int(f["count"]), f["ProcessGuid"].strip("{}")[:1], f["first"], int(f["record"])))
        return out

    def test_a_soft_hyphen_in_readme_is_no_note(self):
        self.config(file_activity={"notes": 1})
        guid = "aaaaaaaa-1111-2222-3333-444444444444"
        self.assertEqual(self.capture([[self.file(2, guid, 0, "C:\\d\\READ\u00adME.md")]]), [])
        process = self.read_state()["activity"]["processes"]["{%s}" % guid]
        self.assertIsNone(process["notes_burst"])
        self.assertEqual(process["notes"], [])

    def test_a_steady_writer_never_reports_and_a_burst_does(self):
        self.config(file_activity={"files": 3, "minutes": 10})
        steady = [self.file(r, "a" * 8 + "-1111-2222-3333-444444444444", (r - 2) * 300) for r in range(2, 12)]
        burst = [self.file(r, "b" * 8 + "-1111-2222-3333-444444444444", 3000 + r) for r in range(12, 15)]
        self.assertEqual(self.capture([steady + burst]),
                         [("files", 3, "b", "2025-01-01T00:50:12.000Z", 14)])

    def test_the_same_stream_reports_alike_however_it_is_sliced(self):
        self.config(file_activity={"files": 2, "minutes": 10})
        a = "a" * 8 + "-1111-2222-3333-444444444444"
        b = "b" * 8 + "-1111-2222-3333-444444444444"
        c = "c" * 8 + "-1111-2222-3333-444444444444"
        # A and B each have one file; C moves the watermark to 70 s. A file
        # exactly the tolerance behind it is counted (A reports); one a
        # millisecond more clears everything and starts afresh (B's 9.999),
        # so B reports only with its next file and A's later one is alone.
        first = [self.file(2, a, 0), self.file(3, b, 0), self.file(4, c, 70)]
        second = [self.file(5, a, 10), self.file(6, b, 9.999), self.file(7, b, 10), self.file(8, a, 10.5)]
        want = [("files", 2, "a", "2025-01-01T00:00:00.000Z", 5),
                ("files", 2, "b", "2025-01-01T00:00:09.999Z", 7)]
        self.assertEqual(self.capture([first, second]), want)
        self.tearDown()
        self.setUp()
        self.config(file_activity={"files": 2, "minutes": 10})
        self.assertEqual(self.capture([first + second]), want)
        self.tearDown()
        self.setUp()
        self.config(file_activity={"files": 2, "minutes": 10})
        self.assertEqual(self.capture([[r] for r in first + second]), want)

    def test_file_and_folder_order_survives_slice_boundaries(self):
        guid = "aaaaaaaa-1111-2222-3333-444444444444"
        # Refresh A behind B, then evict B. Times run backwards inside
        # the tolerance, so effective times tie and real times differ.
        writes = [("a", 5), ("b", 4), ("A", 3), ("c", 2), ("d", 1)]
        records = [self.file(i, guid, t, f"C:\\{folder}\\README.md")
                   for i, (folder, t) in enumerate(writes, 2)]
        for batches in ([records], [records[:2], records[2:4], records[4:]]):
            if len(batches) > 1:
                self.tearDown()
                self.setUp()
            self.config(file_activity={"files": 3, "notes": 3})
            self.assertEqual(self.capture(batches), [
                ("files", 3, "a", "2025-01-01T00:00:03.000Z", 4),
                ("notes", 3, "a", "2025-01-01T00:00:02.000Z", 5)])
            proc = self.read_state()["activity"]["processes"]["{%s}" % guid]
            start = 1735689600000
            times = [[start + 5000, start + t * 1000] for t in (3, 2, 1)]
            self.assertEqual(proc["files"], times)
            self.assertEqual(proc["notes"], [[f"c:\\{d}", *pair] for d, pair in zip("acd", times)])

    def test_a_plain_file_expires_a_folder_that_can_then_return(self):
        guid = "aaaaaaaa-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 10, "notes": 2})
        a = "C:\\a\\README.md"
        b = "C:\\b\\README.md"
        # The plain file drops A at the exact cutoff. A's next write
        # must see neither an old list node nor its old time.
        self.assertEqual(self.capture([[self.file(2, guid, 0, a), self.file(3, guid, 600),
                                        self.file(4, guid, 601, b), self.file(5, guid, 602, a)]]),
                         [("notes", 2, "a", "2025-01-01T00:10:01.000Z", 5)])

    def test_a_burst_escalates_tenfold_and_notes_count_folders(self):
        self.config(file_activity={"files": 2, "notes": 2, "minutes": 10})
        g = "d" * 8 + "-1111-2222-3333-444444444444"
        recs = [self.file(r, g, r) for r in range(2, 22)]
        recs += [self.file(22, g, 30, "C:\\Users\\a\\README.md"), self.file(23, g, 31, "C:\\Users\\a\\README.md"),
                 self.file(24, g, 32, "C:\\Users\\b\\readme.MD")]
        self.assertEqual(self.capture([recs]),
                         [("files", 2, "d", "2025-01-01T00:00:02.000Z", 3),
                          ("files", 20, "d", "2025-01-01T00:00:02.000Z", 21),
                          ("notes", 2, "d", "2025-01-01T00:00:31.000Z", 24)])

    def test_changed_settings_and_old_counts_start_the_detector_afresh(self):
        g = "e" * 8 + "-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 2})
        self.records(SYSMON, [event(SYSMON, 1, 5)])
        self.run_sender("events")
        st = self.read_state()
        st["counts"] = {"{%s}" % g: {"files": 499, "notes": [], "first": rtime(1), "last": rtime(1)}}
        self.write_state(st)
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0)])
        self.run_sender("events")
        self.assertNotIn("counts", self.read_state())
        self.config(file_activity={"files": 3})
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0), self.file(3, g, 1), self.file(4, g, 2)])
        self.run_sender("events")
        self.assertEqual([e for e in self.rx.events() if e["channel"] == "kvakk-sender"], [])
        self.assertEqual(self.read_state()["activity"]["settings"], {"files": 3, "notes": 20, "minutes": 10})

    def test_settings_changed_back_do_not_revive_the_old_window(self):
        g = "1" * 8 + "-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 2})
        self.assertEqual(self.capture([[self.file(2, g, 0)]]), [])
        self.config(file_activity={"files": 3})
        self.run_sender("events")
        self.assertNotIn("activity", self.read_state())
        self.config(file_activity={"files": 2})
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0), self.file(3, g, 1)])
        self.run_sender("events")
        self.assertEqual([e for e in self.rx.events() if e["channel"] == "kvakk-sender"], [])

    def test_both_senders_read_times_and_process_keys_alike(self):
        self.config(file_activity={"files": 2})
        upper = "ABCDEF12-1111-2222-3333-444444444444"
        recs = [self.file(2, upper, 0), self.file(3, upper.lower(), 0)]
        # A nine-digit fraction is truncated to the millisecond.
        recs.append(event(SYSMON, 4, 11, [("ProcessGuid", "{%s}" % upper), ("Image", "C:\\x\\w.exe"),
                                          ("UtcTime", "2025-01-01 00:00:00.123999999"),
                                          ("TargetFilename", "C:\\d\\x.txt")]))
        self.assertEqual(self.capture([recs]), [("files", 2, "A", "2025-01-01T00:00:00.000Z", 4)])
        self.assertEqual(sorted(self.read_state()["activity"]["processes"]), ["{%s}" % upper, "{%s}" % upper.lower()])
        self.assertEqual(self.read_state()["activity"]["processes"]["{%s}" % upper]["files"][-1][1], 1735689600123)

    def test_either_sender_carries_on_the_other_ones_open_window(self):
        # Both senders are at hand only on the --exe pass, which builds one.
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        g = "f" * 8 + "-1111-2222-3333-444444444444"
        for first_cmd, second_cmd in ((ps, exe), (exe, ps)):
            self.config(file_activity={"files": 3})
            recs = [event(SYSMON, 1, 5)]
            for cmd, batch in ((first_cmd, []), (first_cmd, [self.file(2, g, 0), self.file(3, g, 1)]),
                               (second_cmd, [self.file(4, g, 2)])):
                recs = recs + batch
                self.records(SYSMON, recs)
                p = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=180)
                self.assertEqual(p.returncode, 0, f"{p.stdout!r} {p.stderr!r} {self.log()!r}")
            reports = [dict(e["fields"]) for e in self.rx.events() if e["channel"] == "kvakk-sender"]
            self.assertEqual([(r["count"], r["first"], r["record"]) for r in reports],
                             [("3", "2025-01-01T00:00:00.000Z", "4")], first_cmd[0])
            self.tearDown()
            self.setUp()

    # kvakk#31: an application's scratch folder written over SMB.

    def test_an_excluded_folder_counts_toward_no_files_burst(self):
        self.config(file_activity={"files": 2, "notes": 2, "minutes": 10,
                                   "exclude": [{"image": "System", "folder": "C:\\App\\Scratch"},
                                               {"image": "system", "folder": "c:\\app\\scratch"}]})
        g = "4" * 8 + "-1111-2222-3333-444444444444"
        scratch = [self.file(r, g, r, f"C:\\APP\\scratch\\u{r}.tdb", image="SYSTEM") for r in range(2, 12)]
        # A subfolder is not excluded. A README.md in the folder counts as
        # a note though not as a file.
        other = [self.file(12, g, 20, "C:\\App\\Scratch\\sub\\x.tdb", image="System"),
                 self.file(13, g, 21, "C:\\App\\Scratch\\README.md", image="System"),
                 self.file(14, g, 22, "C:\\d\\README.md", image="System")]
        self.assertEqual(self.capture([scratch + other]),
                         [("files", 2, "4", "2025-01-01T00:00:20.000Z", 14),
                          ("notes", 2, "4", "2025-01-01T00:00:21.000Z", 14)])
        activity = self.read_state()["activity"]
        self.assertEqual(activity["settings"]["exclude"], [{"image": "system", "folder": "c:\\app\\scratch"}])
        self.assertEqual(len(activity["processes"]["{%s}" % g]["files"]), 2)

    def test_another_image_in_an_excluded_folder_still_counts(self):
        self.config(file_activity={"files": 2, "exclude": [{"image": "System", "folder": "C:\\s"}]})
        g = "7" * 8 + "-1111-2222-3333-444444444444"
        recs = [self.file(2, g, 0, "C:\\s\\a.tdb"), self.file(3, g, 1, "C:\\s\\b.tdb")]
        self.assertEqual(self.capture([recs]), [("files", 2, "7", "2025-01-01T00:00:00.000Z", 3)])

    def test_an_excluded_file_still_moves_the_clock(self):
        # The excluded file at 200 s puts the watermark past the tolerance,
        # so the counted one at 100 s is a clock discontinuity and the
        # earlier files are forgotten: no burst.
        self.config(file_activity={"files": 3, "exclude": [{"image": "System", "folder": "C:\\s"}]})
        g = "5" * 8 + "-1111-2222-3333-444444444444"
        recs = [self.file(2, g, 0), self.file(3, g, 1), self.file(4, g, 200, "C:\\s\\x.tdb", image="System"),
                self.file(5, g, 100)]
        self.assertEqual(self.capture([recs]), [])
        st = self.read_state()
        self.assertEqual(st["anchors"][SYSMON]["record"], 5)
        activity = st["activity"]
        self.assertEqual(activity["watermark"], 1735689600000 + 100_000)
        self.assertEqual(activity["processes"]["{%s}" % g]["files"], [[1735689600000 + 100_000] * 2])

    def test_a_repeated_field_grants_no_exclusion(self):
        self.config(file_activity={"files": 2, "exclude": [{"image": "System", "folder": "C:\\s"}]})
        g = "8" * 8 + "-1111-2222-3333-444444444444"
        two_targets = event(SYSMON, 2, 11, [("ProcessGuid", "{%s}" % g), ("Image", "System"),
                                            ("UtcTime", "2025-01-01 00:00:00.000"),
                                            ("TargetFilename", "C:\\s\\a.tdb"), ("TargetFilename", "C:\\d\\a.txt")])
        two_images = event(SYSMON, 3, 11, [("ProcessGuid", "{%s}" % g), ("Image", "System"), ("Image", "C:\\x\\w.exe"),
                                           ("UtcTime", "2025-01-01 00:00:01.000"),
                                           ("TargetFilename", "C:\\s\\b.tdb")])
        self.assertEqual(self.capture([[two_targets, two_images]]),
                         [("files", 2, "8", "2025-01-01T00:00:00.000Z", 3)])

    def test_changed_exclusions_start_the_detector_afresh(self):
        g = "6" * 8 + "-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 3})
        self.assertEqual(self.capture([[self.file(2, g, 0), self.file(3, g, 1)]]), [])
        self.config(file_activity={"files": 3, "exclude": [{"image": "System", "folder": "C:\\s"}]})
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0), self.file(3, g, 1), self.file(4, g, 2)])
        self.run_sender("events")
        self.assertEqual([e for e in self.rx.events() if e["channel"] == "kvakk-sender"], [])
        st = self.read_state()
        self.assertEqual(st["anchors"][SYSMON]["record"], 4)
        self.assertEqual(st["activity"]["settings"]["exclude"], [{"image": "system", "folder": "c:\\s"}])
        self.assertEqual(len(st["activity"]["processes"]["{%s}" % g]["files"]), 1)

    def test_an_empty_exclusion_list_is_no_list(self):
        g = "9" * 8 + "-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 3})
        self.assertEqual(self.capture([[self.file(2, g, 0), self.file(3, g, 1)]]), [])
        self.config(file_activity={"files": 3, "exclude": []})
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0), self.file(3, g, 1), self.file(4, g, 2)])
        self.run_sender("events")
        self.assertEqual(len([e for e in self.rx.events() if e["channel"] == "kvakk-sender"]), 1)
        self.assertNotIn("exclude", self.read_state()["activity"]["settings"])

    def test_file_activity_exclusions_must_be_well_formed(self):
        for bad in ({}, [{"image": "System"}], [{"image": "", "folder": "C:\\s"}], [{"image": "System", "folder": "C:\\"}],
                    [{"image": 1, "folder": "C:\\s"}], None, [None], "C:\\s"):
            self.config(file_activity={"exclude": bad})
            before = len(self.log())
            self.run_sender("events", code=1)
            self.assertIn("file_activity exclude", self.log()[before:], bad)

    def test_either_sender_carries_on_the_other_ones_exclusions(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        g = "2" * 8 + "-1111-2222-3333-444444444444"
        # One list, spelt two ways: its canonical order is UTF-8 byte order,
        # which puts U+E000 ahead of U+10000 where UTF-16 would not.
        one = [{"image": "System", "folder": "C:\\\U00010000"}, {"image": "SYSTEM", "folder": "C:\\\ue000"},
               {"image": "System", "folder": "C:\\S"}]
        two = [{"image": "system", "folder": "c:\\s"}, {"image": "system", "folder": "C:\\\ue000"},
               {"image": "system", "folder": "c:\\\U00010000"}, {"image": "System", "folder": "c:\\S"}]
        for first_cmd, second_cmd in ((ps, exe), (exe, ps)):
            recs = [event(SYSMON, 1, 5)]
            for cmd, cfg, batch in ((first_cmd, one, []),
                                    (first_cmd, one, [self.file(2, g, 0), self.file(3, g, 1, "C:\\s\\a.tdb", image="System")]),
                                    (second_cmd, two, [self.file(4, g, 2, "C:\\s\\b.tdb", image="System"),
                                                       self.file(5, g, 3)])):
                self.config(file_activity={"files": 2, "exclude": cfg})
                recs = recs + batch
                self.records(SYSMON, recs)
                p = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                                   capture_output=True, text=True, timeout=180)
                self.assertEqual(p.returncode, 0, f"{p.stdout!r} {p.stderr!r} {self.log()!r}")
            reports = [dict(e["fields"]) for e in self.rx.events() if e["channel"] == "kvakk-sender"]
            self.assertEqual([(r["count"], r["first"], r["record"]) for r in reports],
                             [("2", "2025-01-01T00:00:00.000Z", "5")], first_cmd[0])
            self.assertEqual(self.read_state()["activity"]["settings"]["exclude"],
                             [{"image": "system", "folder": "c:\\s"}, {"image": "system", "folder": "c:\\\ue000"},
                              {"image": "system", "folder": "c:\\\U00010000"}])
            self.tearDown()
            self.setUp()

    # kvakk#36: Edge installing a new version of itself, as SYSTEM.

    EDGE_SETUP = ("C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\"
                  "{D39C659C-EE4F-43CE-BCF3-3C5CE5822660}\\EDGEMITMP_EF8C9.tmp\\setup.exe")
    EDGE_CORE = "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\159.0.4402.72\\"

    def edge_file(self, record, guid, at, target, image=EDGE_SETUP, user="NT AUTHORITY\\SYSTEM", extra=()):
        """A Sysmon 11 with a User, as Sysmon writes it, and `extra` fields."""
        t = datetime.datetime(2025, 1, 1) + datetime.timedelta(seconds=at)
        utc = t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}"
        return event(SYSMON, record, 11, [("ProcessGuid", "{%s}" % guid), ("Image", image), ("UtcTime", utc),
                                          ("TargetFilename", target), ("User", user), *extra])

    def test_edge_installing_its_own_version_opens_no_files_burst(self):
        self.config(file_activity={"files": 3})
        g = "a1" * 4 + "-1111-2222-3333-444444444444"
        own = [self.edge_file(r, g, r, f"{self.EDGE_CORE}VisualElements\\f{r}.pri") for r in range(2, 8)]
        own += [self.edge_file(8, g, 8, "c:\\program files (x86)\\microsoft\\edge\\application\\1.2.3.4\\msedge.dll",
                               image=self.EDGE_SETUP.lower(), user="nt authority\\system")]
        # Odd but whole components, which both senders read alike: one that
        # starts with a line feed, and soft hyphens, neither empty nor a dot.
        own += [self.edge_file(9, g, 9, f"{self.EDGE_CORE}\nx.pri"),
                self.edge_file(10, g, 10, f"{self.EDGE_CORE}\u00ad\\.\u00ad\\x.pri")]
        self.assertEqual(self.capture([own]), [])
        self.assertEqual(self.read_state()["activity"]["processes"]["{%s}" % g]["files"], [])

    def test_a_repeated_field_is_no_edge_update(self):
        self.config(file_activity={"files": 2})
        g = "f6" * 4 + "-1111-2222-3333-444444444444"
        two_users = self.edge_file(2, g, 0, self.EDGE_CORE + "a.pri", extra=[("User", "NT AUTHORITY\\SYSTEM")])
        two_targets = self.edge_file(3, g, 1, self.EDGE_CORE + "b.pri",
                                     extra=[("TargetFilename", self.EDGE_CORE + "c.pri")])
        self.assertEqual(self.capture([[two_users, two_targets]]),
                         [("files", 2, "f", "2025-01-01T00:00:00.000Z", 3)])

    def test_edges_installer_writing_elsewhere_and_lookalikes_still_count(self):
        self.config(file_activity={"files": 3})
        g = "b2" * 4 + "-1111-2222-3333-444444444444"
        h = "c3" * 4 + "-1111-2222-3333-444444444444"
        k = "d4" * 4 + "-1111-2222-3333-444444444444"
        lookalike = "C:\\Program Files (x86)\\Microsoft\\EdgeUpdate\\Install\\staging\\worker.exe"
        # The installer's own files count nothing; its writes elsewhere,
        # a lookalike's or another account's into Edge's folder count.
        recs = [self.edge_file(2, g, 0, self.EDGE_CORE + "a.pri"),
                self.edge_file(3, g, 1, "C:\\Users\\a\\x.docx"),
                self.edge_file(4, g, 2, self.EDGE_CORE + "..\\..\\..\\..\\Users\\a\\y.docx"),
                self.edge_file(5, g, 3, "C:\\Program Files (x86)\\Microsoft\\EdgeCore\\z.pri"),
                self.edge_file(6, h, 4, self.EDGE_CORE + "a.pri", image=lookalike),
                self.edge_file(7, h, 5, self.EDGE_CORE + "b.pri", image=lookalike),
                self.edge_file(8, h, 6, self.EDGE_CORE + "c.pri", image=lookalike),
                self.edge_file(9, k, 7, self.EDGE_CORE + "a.pri", user="HOST\\admin"),
                self.edge_file(10, k, 8, self.EDGE_CORE + "b.pri", user="HOST\\admin"),
                self.edge_file(11, k, 9, self.EDGE_CORE + "c.pri", user="HOST\\admin")]
        self.assertEqual(self.capture([recs]),
                         [("files", 3, "b", "2025-01-01T00:00:01.000Z", 5),
                          ("files", 3, "c", "2025-01-01T00:00:04.000Z", 8),
                          ("files", 3, "d", "2025-01-01T00:00:07.000Z", 11)])

    # kvakk#52: Firefox writing below a profile path of its account's name.

    FIREFOX = "C:\\Program Files\\Mozilla Firefox\\firefox.exe"
    FF_USER = "CORP\\alice"
    FF_ROAMING = "C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\x1.default-release\\"
    FF_LOCAL = "C:\\Users\\alice\\AppData\\Local\\Mozilla\\Firefox\\Profiles\\x1.default-release\\"

    def firefox_file(self, record, guid, target, image=FIREFOX, user=FF_USER, extra=()):
        return self.edge_file(record, guid, record, target, image=image, user=user, extra=extra)

    def test_firefox_writing_its_profile_opens_no_files_burst(self):
        self.config(file_activity={"files": 3, "notes": 2})
        g = "a7" * 4 + "-1111-2222-3333-444444444444"
        own = [self.firefox_file(2, g, self.FF_ROAMING + "datareporting\\glean\\db\\data.safe.tmp"),
               self.firefox_file(3, g, self.FF_ROAMING + "prefs-1.js"),
               self.firefox_file(4, g, self.FF_LOCAL + "cache2\\entries\\A1"),
               self.firefox_file(5, g, self.FF_LOCAL.lower().replace("alice", "ALICE.corp") + "x",
                                 image=self.FIREFOX.upper(), user="corp\\Alice"),
               # Whole components a linguistic comparison would call empty or a dot.
               self.firefox_file(6, g, self.FF_ROAMING + "\u00ad\\.\u00ad\\x")]
        # A README.md there is no file of a burst, but still a note.
        notes = [self.firefox_file(7, g, self.FF_ROAMING + "a\\README.md"),
                 self.firefox_file(8, g, self.FF_ROAMING + "b\\README.md")]
        self.assertEqual(self.capture([own + notes]), [("notes", 2, "a", "2025-01-01T00:00:07.000Z", 8)])
        self.assertEqual(self.read_state()["activity"]["processes"]["{%s}" % g]["files"], [])

    def test_firefox_writing_elsewhere_still_counts_from_its_first_file(self):
        self.config(file_activity={"files": 3})
        g = "b7" * 4 + "-1111-2222-3333-444444444444"
        recs = [self.firefox_file(r, g, f"{self.FF_LOCAL}cache2\\entries\\{r}") for r in range(2, 8)]
        recs += [self.firefox_file(8, g, "D:\\data\\a.docx"), self.firefox_file(9, g, self.FF_ROAMING + "x"),
                 self.firefox_file(10, g, "D:\\data\\b.docx"), self.firefox_file(11, g, "D:\\data\\c.docx")]
        self.assertEqual(self.capture([recs]), [("files", 3, "b", "2025-01-01T00:00:08.000Z", 11)])

    def test_what_is_not_firefox_in_its_accounts_profile_still_counts(self):
        """Each case is a process of its own whose one file reports."""
        self.config(file_activity={"files": 1})
        profile = "AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\"
        x = self.FF_ROAMING + "x"
        cases = [
            (x, {"image": "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe"}),
            (x, {"image": "C:\\Users\\alice\\Mozilla Firefox\\firefox.exe"}),
            (x, {"image": "C:\\Windows\\system32\\msiexec.exe"}),
            (x, {"user": "NT AUTHORITY\\SYSTEM"}),
            (x, {"user": "CORP\\bob"}),
            (x, {"user": "alice"}),
            (x, {"user": "A\\CORP\\alice"}),
            (x, {"extra": [("User", self.FF_USER)]}),
            (x, {"extra": [("Image", self.FIREFOX)]}),
            (x, {"extra": [("TargetFilename", x)]}),
            (f"C:\\Users\\alice.smith\\{profile}p\\x", {}),
            (f"C:\\Users\\alice.CORP.000\\{profile}p\\x", {}),
            (f"D:\\Users\\alice\\{profile}p\\x", {}),
            (f"C:\\Users\\alice\\{profile}x", {}),
            (f"C:\\Users\\alice\\{profile}p\\", {}),
            (f"C:\\Users\\alice\\{profile}p\\..\\..\\x", {}),
            (f"C:\\Users\\alice\\{profile}p\\a/x", {}),
            ("C:\\Users\\alice\\AppData\\Roaming\\Mozilla\\Firefox\\profiles.ini", {}),
            ("C:\\Users\\alice\\AppData\\LocalLow\\Mozilla\\Firefox\\Profiles\\p\\x", {}),
        ]
        recs = [self.firefox_file(r, f"{r:08d}-1111-2222-3333-444444444444", target, **kw)
                for r, (target, kw) in enumerate(cases, 2)]
        got = [r[4] for r in self.capture([recs])]
        self.assertEqual(got, list(range(2, 2 + len(cases))))

    def test_msiexec_writing_a_vendor_folder_still_reports(self):
        self.config(file_activity={"files": 3})
        g = "c7" * 4 + "-1111-2222-3333-444444444444"
        recs = [self.edge_file(r, g, r, f"C:\\Program Files\\Common Files\\Vendor\\f{r}.dll",
                               image="C:\\Windows\\system32\\msiexec.exe") for r in range(2, 5)]
        self.assertEqual(self.capture([recs]), [("files", 3, "c", "2025-01-01T00:00:02.000Z", 4)])

    def test_msiexec_writing_its_own_folders_still_reports(self):
        """kvakk#72: a product updating itself through the installer service.
        The installer's rollback copies and package cache count as well."""
        self.config(file_activity={"files": 3})
        g = "d7" * 4 + "-1111-2222-3333-444444444444"
        targets = ["C:\\Config.Msi\\1a2b3c.rbf", "C:\\Windows\\Installer\\1a2b3d.msi",
                   "C:\\Windows\\System32\\drivers\\vendor.sys"]
        recs = [self.edge_file(r, g, r, target, image="C:\\Windows\\system32\\msiexec.exe")
                for r, target in enumerate(targets, 2)]
        self.assertEqual(self.capture([recs]), [("files", 3, "d", "2025-01-01T00:00:02.000Z", 4)])

    def test_activity_kept_under_older_built_in_rules_starts_afresh(self):
        g = "e5" * 4 + "-1111-2222-3333-444444444444"
        self.config(file_activity={"files": 3})
        self.assertEqual(self.capture([[self.file(2, g, 0), self.file(3, g, 1)]]), [])
        st = self.read_state()
        self.assertEqual(st["activity"]["version"], 3)
        st["activity"]["version"] = 2
        self.write_state(st)
        self.records(SYSMON, [event(SYSMON, 1, 5), self.file(2, g, 0), self.file(3, g, 1), self.file(4, g, 2)])
        self.run_sender("events")
        self.assertEqual([e for e in self.rx.events() if e["channel"] == "kvakk-sender"], [])
        st = self.read_state()
        self.assertEqual(st["anchors"][SYSMON]["record"], 4)
        self.assertEqual((st["activity"]["version"], len(st["activity"]["processes"]["{%s}" % g]["files"])), (3, 1))

    def test_file_activity_settings_must_be_whole_numbers_in_range(self):
        for bad in ({"files": 0}, {"notes": 10001}, {"minutes": 1441}, {"files": 500.0}, {"minutes": None},
                    {"files": "500"}, []):
            self.config(file_activity=bad)
            self.run_sender("events", code=1)
            self.assertIn("file_activity", self.log(), bad)


class Queue(Base):
    def queue_post(self, n_events, name_no=1, host="server-01", kind="post"):
        post = {"id": f"{kind}-{uuid.uuid4().hex}", "host": host, "sent": rtime(0),
                "sender": "test", "events": [{"n": i} for i in range(n_events)]}
        path = os.path.join(self.state, "queue", f"{name_no:012d}-events-{post['id']}.json")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(post, f)
        with open(os.path.join(self.state, "queue.counter"), "w") as f:
            f.write(str(name_no))
        return post

    def test_damaged_post_is_sent_unchanged_and_the_next_drains(self):
        self.queue_post(1)
        name, = self.queued()
        with open(os.path.join(self.state, "queue", name), "wb") as f:
            f.write(b'{"events":[')
        good = self.queue_post(1, 2)
        self.run_sender("events")
        first, second = self.rx.requests
        self.assertEqual(first[1], b'{"events":[')
        self.assertEqual(json.loads(second[1]), good)
        self.assertEqual((self.queued(), self.rejected()), ([], [name]))

    def test_a_failed_metadata_probe_cannot_restart_the_counter(self):
        self.queue_post(1, 42)
        path = os.path.join(self.state, "queue.counter")
        self.rx.answer = lambda e, b: (503, b"")
        # A preliminary existence check would fail once, then the write
        # would succeed. A direct open can read the old number.
        p = self.start(cmd=[STRACE, "-f", "-qq", "-o", os.devnull, "-P", path,
                            "-e", "inject=newfstatat,statx:when=1:error=EIO", *sender_cmd("periodic")])
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        self.assertEqual([int(n[:12]) for n in self.queued()], [42, 43])

    def test_a_failed_flush_leaves_no_temporary_file(self):
        p = self.start(cmd=[STRACE, "-f", "-qq", "-o", os.devnull,
                            "-e", "inject=fsync:error=ENOSPC", *sender_cmd("events")])
        self.assertEqual(p.wait(timeout=120), 1, self.log())
        self.assertFalse([n for n in os.listdir(self.state) if ".tmp-" in n])

    @waits(30)
    def test_stalled_answer_to_a_queued_post_is_cut_off_and_kept(self):
        self.queue_post(1)
        name, = self.queued()
        self.rx.answer = lambda e, b: "stall"
        started = time.monotonic()
        self.run_sender("events")
        self.assertLess(time.monotonic() - started, STALL_LIMIT)
        self.assertEqual((len(self.rx.requests), self.queued()), (1, [name]))
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender("events")
        first, again = (d for _, d, _ in self.rx.requests)
        self.assertEqual(again, first)
        self.assertEqual(self.queued(), [])

    def test_split_on_413_and_reject_on_400(self):
        self.queue_post(5)
        self.rx.answer = lambda e, b: (refused(413) if e == "events" and len(b["events"]) > 2
                                       else refused(400) if e == "events" and {"n": 4} in b["events"]
                                       else stored(e, b["id"]))
        self.run_sender("events")
        self.run_sender("events")
        self.run_sender("events")
        sent = [x["n"] for b in self.rx.bodies("events") if len(b["events"]) == 1 or b["events"] == [{"n": 0}, {"n": 1}]
                for x in b["events"]]
        self.assertEqual(sorted(set(sent)), [0, 1, 2], "[3, 4] was refused")
        self.assertEqual(self.queued(), [])
        self.assertEqual(len(self.rejected()), 1)

    def test_split_halves_keep_the_parent_host(self):
        post = self.queue_post(4, host="old-name")
        self.rx.answer = lambda e, b: refused(413) if b["id"] == post["id"] else stored(e, b["id"])
        self.run_sender("events")
        self.run_sender("events")
        halves = [b for b in self.rx.bodies("events") if b["id"] != post["id"]]
        self.assertEqual([b["host"] for b in halves], ["old-name", "old-name"])
        self.assertEqual(self.queued(), [])

    def test_kill_between_split_writes_and_removing_the_original(self):
        """Killed at the original's unlink, before it runs: the original and
        both halves stay queued. The contract lets the next pass split it
        again; every event arrives, repeats included."""
        post = self.queue_post(4)
        name = self.queued()[0]
        original = os.path.join(self.state, "queue", name)
        with open(original, "rb") as f:
            original_bytes = f.read()
        accepted = []

        def answer(e, b):
            if b["id"] == post["id"]:
                return refused(413)
            accepted.append(b)
            return stored(e, b["id"])
        self.rx.answer = answer
        cmd = [STRACE, "-f", "-qq", "-o", os.devnull, "-P", original, "-e", "trace=unlink,unlinkat",
               "-e", "inject=unlink,unlinkat:signal=KILL", *sender_cmd("events")]
        r = subprocess.run(cmd, env=self.env(), cwd=self.state, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, timeout=180, check=False)
        self.assertIn(r.returncode, KILLED, f"killed at the unlink; {r.stderr!r} {self.log()!r}")
        queued = self.queued()
        self.assertEqual(len(queued), 3, "original and both halves")
        self.assertIn(name, queued)
        with open(original, "rb") as f:
            self.assertEqual(f.read(), original_bytes)
        halves = []
        for n in queued:
            if n != name:
                with open(os.path.join(self.state, "queue", n)) as f:
                    halves.append(json.load(f))
        self.assertNotIn(post["id"], [h["id"] for h in halves])
        self.assertEqual(len({h["id"] for h in halves}), 2)
        self.assertEqual(halves[0]["events"] + halves[1]["events"], post["events"])
        self.assertEqual(accepted, [])
        # The next pass sends the two halves it finds and the original, and
        # splits that again.
        self.run_sender("events")
        self.assertEqual(self.queued(), [])
        delivered = [x for b in accepted for x in b["events"]]
        self.assertEqual(sorted(delivered, key=lambda x: x["n"]), sorted(post["events"] * 2, key=lambda x: x["n"]))

    def test_overlapping_drains_split_once(self):
        post = self.queue_post(4)
        gate = threading.Event()

        def answer(e, b):
            if b["id"] == post["id"]:
                gate.wait(60)
                return refused(413)
            return stored(e, b["id"])
        self.rx.answer = answer
        runs = [self.start("events") for _ in range(3)]
        # Answered only once the two runs without the claim have come and
        # gone, so the drains did overlap. The holder's request is cut off
        # after 30 s; then it is no holder, and the count below fails.
        deadline = time.monotonic() + 60
        while sum(p.poll() is not None for p in runs) < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        gate.set()
        for p in runs:
            self.assertEqual(p.wait(timeout=120), 0, self.log())
        tries = [b for b in self.rx.bodies("events") if b["id"] == post["id"]]
        halves = [b for b in self.rx.bodies("events") if b["id"] != post["id"]]
        self.assertEqual(len(tries), 1, "one run held the claim; the others found it busy")
        self.assertEqual(len(halves) + len(self.queued()), 2, "two halves, sent or queued")

    def test_kill_after_queue_write_before_anchor_move(self):
        self.records("Security", [event("Security", 5, 4719)])
        self.run_sender("events")
        self.records("Security", [event("Security", 5, 4719), event("Security", 6, 1102)])
        # toxml: before-check 1, after-check 2, the record read 3, the anchor's time 4.
        self.scenario["holds"] = [{"kind": "toxml", "nth": 4}]
        self.save()
        self.rx.answer = lambda e, b: (503, b"")
        p = self.start("events")
        self.wait_held("toxml", 4)
        self.assertEqual(len(self.queued()), 1, "the post is durable first")
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 5, "the anchor has not moved")
        p.kill()
        p.wait()
        self.scenario["holds"] = []
        self.save()
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual(self.queued(), [])
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 6)
        self.assertIn(6, [e["record"] for e in self.rx.events()])

    def heartbeat_stuck(self):
        """A queued heartbeat, the oldest post, that is never acknowledged,
        nor is any other heartbeat."""
        name = f"000000000001-heartbeat-{'h' * 8}.json"
        os.makedirs(os.path.join(self.state, "queue"), exist_ok=True)
        with open(os.path.join(self.state, "queue", name), "w") as f:
            json.dump({"id": "h" * 8, "host": "server-01"}, f)
        with open(os.path.join(self.state, "queue.counter"), "w") as f:
            f.write("1")
        self.rx.answer = lambda e, b: (503, b"") if e == "heartbeat" else stored(e, b["id"])
        return name

    def two_channels(self):
        """An event to send in each of two channels, both anchored."""
        self.channels = {"Security": [1102], "System": [104]}
        self.config()
        self.write_state({"anchors": {ch: {"record": 1, "time": rtime(1)} for ch in self.channels}, "read": {}})
        for ch, number in (("Security", 1102), ("System", 104)):
            provider = "Microsoft-Windows-Eventlog" if ch == "System" else None
            self.records(ch, [event(ch, r, number, provider=provider) for r in (1, 2)])

    def marks(self):
        return sorted(n for n in os.listdir(os.path.join(self.state, "queue")) if n.endswith(".tried"))

    def order(self):
        """The id of each request, in order."""
        return [b["id"] for b in self.rx.bodies()]

    def wait_for(self, what, holds):
        deadline = time.monotonic() + 60
        while not holds():
            self.assertLess(time.monotonic(), deadline, f"{what}; log {self.log()!r}")
            time.sleep(0.02)

    def test_what_another_run_captured_goes_before_a_heartbeat_in_flight(self):
        self.heartbeat_stuck()
        gate = threading.Event()
        self.addCleanup(gate.set)

        def answer(e, b):
            if b["id"] == "h" * 8:
                gate.wait(60)
            return (503, b"") if e == "heartbeat" else stored(e, b["id"])
        self.rx.answer = answer
        holder = self.start("events")
        self.wait_for("the old heartbeat is on its way", lambda: self.order() == ["h" * 8])
        self.two_channels()
        # A periodic run stopped between the channels, the first one's event
        # queued and its anchor moved, and an event run waiting for the lock.
        reader = self.held(2, "periodic")
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 2)
        self.assertEqual(self.rx.events(), [])
        waiting = self.start("events")
        time.sleep(1)
        self.assertIsNone(waiting.poll())
        self.go_on(reader, 2)
        self.assertEqual(waiting.wait(timeout=120), 0, self.log())
        self.assertEqual(sorted(e["channel"] for e in self.rx.events()), ["Security", "System"])
        self.assertIsNone(holder.poll(), "all while the heartbeat was on its way")
        self.assertEqual(self.order().count("h" * 8), 1)
        gate.set()
        self.assertEqual(holder.wait(timeout=120), 0, self.log())

    def test_what_a_killed_run_captured_goes_before_the_backlog(self):
        stuck = self.heartbeat_stuck()
        self.two_channels()
        p = self.held(2)
        self.assertEqual(self.read_state()["anchors"]["Security"]["record"], 2, "the anchor has moved")
        p.kill()
        p.wait()
        self.scenario["holds"] = []
        self.save()
        self.assertEqual(self.rx.requests, [])
        self.run_sender("events")
        self.assertEqual([e["channel"] for e in self.rx.events()], ["kvakk-sender", "Security", "System"],
                         "the read it was killed in, then the events by number")
        self.assertEqual(self.order()[3:], ["h" * 8], "then the oldest")
        self.assertEqual(self.queued(), [stuck])

    def test_a_post_goes_ahead_of_the_queue_once(self):
        # Refused for now, both are tried, and order holds from then on.
        a, b = self.queue_post(1, 2), self.queue_post(1, 3)
        stuck = self.heartbeat_stuck()
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender("events")
        self.assertEqual(self.order(), [a["id"], b["id"], "h" * 8])
        self.assertEqual(self.marks(), [n.replace(".json", ".tried") for n in self.queued() if n != stuck])
        self.rx.requests.clear()
        c = self.queue_post(1, 4)
        self.run_sender("events")
        self.assertEqual(self.order(), [c["id"], "h" * 8], "only the new one, though both older ones wait")
        self.rx.requests.clear()
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), ["h" * 8, a["id"], b["id"], c["id"]], "oldest first")
        self.assertEqual((self.queued(), self.marks()), ([], []))

    def test_a_post_captured_while_the_backlog_is_sent_goes_next(self):
        old = [self.queue_post(1, n) for n in (1, 2, 3)]
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender("events")
        self.rx.requests.clear()
        new = []

        def answer(e, b):
            if b["id"] == old[0]["id"]:
                new.append(self.queue_post(1, 4))
            return stored(e, b["id"])
        self.rx.answer = answer
        self.run_sender("events")
        self.assertEqual(self.order(), [p["id"] for p in (old[0], new[0], old[1], old[2])])

    def test_a_post_another_run_tried_or_finished_meanwhile_is_not_sent_as_new(self):
        a, b, c, d = (self.queue_post(1, n) for n in (1, 2, 3, 4))
        path = {p["id"]: os.path.join(self.state, "queue", n) for p, n in zip((a, b, c, d), self.queued())}

        def answer(e, body):
            # As if other runs had tried one and sent the other.
            if body["id"] == a["id"] and os.path.exists(path[c["id"]]):
                os.remove(path[c["id"]])
                open(path[b["id"]].replace(".json", ".tried"), "w").close()
            return (503, b"")
        self.rx.answer = answer
        self.run_sender("events")
        self.assertEqual(self.order(), [a["id"], d["id"]], "and the backlog waits for its oldest")

    @waits(3)
    def test_a_post_tried_between_its_pick_and_its_claim_is_not_sent_as_new(self):
        a, b = self.queue_post(1, 1), self.queue_post(1, 2)
        path = os.path.join(self.state, "queue", self.queued()[1])
        self.rx.answer = lambda e, body: (503, b"")
        # The open that claims b is 3 s late, and the mark comes in between.
        p = self.start(cmd=[STRACE, "-f", "-qq", "-o", os.devnull, "-P", path, "-e", "trace=openat",
                            "-e", "inject=openat:delay_enter=3000000", *sender_cmd("events")])
        self.wait_for("the first is tried", self.marks)
        time.sleep(1)
        open(path.replace(".json", ".tried"), "w").close()
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        self.assertEqual(self.order(), [a["id"]], self.log())
        self.assertEqual(len(self.queued()), 2)

    def test_a_folder_in_a_marks_place_is_no_mark(self):
        a, b = self.queue_post(1, 1), self.queue_post(1, 2)
        os.makedirs(os.path.join(self.state, "queue", self.queued()[0].replace(".json", ".tried")))
        self.rx.answer = lambda e, body: (503, b"")
        for _ in range(2):
            self.run_sender("events")
        self.assertEqual(self.order(), [a["id"], b["id"], a["id"]])

    def firewall_post(self, name_no, **kw):
        return self.queue_post(1, name_no, kind="firewall", **kw)

    def ids(self, *posts):
        return [p["id"] for p in posts]

    def test_firewall_events_are_queued_as_such(self):
        self.channels = {FIREWALL: [2097], "Security": [1102]}
        self.config()
        self.write_state({"anchors": {ch: {"record": 1, "time": rtime(1)} for ch in self.channels}, "read": {}})
        self.records(FIREWALL, [event(FIREWALL, r, 2097) for r in (1, 2)])
        self.records("Security", [event("Security", r, 1102) for r in (1, 2)])
        self.run_sender("events")
        self.assertEqual({b["events"][0]["channel"]: b["id"].startswith("firewall-") for b in self.rx.bodies("events")},
                         {FIREWALL: True, "Security": False})

    def test_firewall_posts_keep_their_order_when_the_first_fails(self):
        # The network comes up between two requests: the newer firewall post is
        # left, and nothing else is.
        a, b, c = self.firewall_post(1), self.firewall_post(2), self.queue_post(1, 3)
        self.rx.answer = lambda e, p: (503, b"") if p["id"] == a["id"] else stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a, c))
        self.assertEqual(len(self.marks()), 1, "the newer one is not tried")
        # The next run sends the older one first, though it was tried, after
        # every other new post.
        self.rx.requests.clear()
        d, e = self.firewall_post(4), self.queue_post(1, 5)
        self.rx.answer = lambda e, p: stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(e, a, b, d))
        self.assertEqual((self.queued(), self.marks()), ([], []))

    def test_a_firewall_post_never_taken_keeps_no_newer_one_back_for_good(self):
        a, b = self.firewall_post(1), self.firewall_post(2)
        self.rx.answer = lambda e, p: (503, b"") if p["id"] == a["id"] else stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a))
        self.rx.requests.clear()
        c = self.firewall_post(3)
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a, b, c))
        self.assertEqual(len(self.queued()), 1)

    def test_a_firewall_post_never_taken_leaves_the_newer_ones_in_order(self):
        a = self.firewall_post(1)
        self.rx.answer = lambda e, p: (503, b"")
        self.run_sender("events")
        self.rx.requests.clear()
        b, c = self.firewall_post(2), self.firewall_post(3)
        self.rx.answer = lambda e, p: stored(e, p["id"]) if p["id"] == c["id"] else (503, b"")
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a, b), "the last waits for the second")
        self.rx.requests.clear()
        self.rx.answer = lambda e, p: (503, b"") if p["id"] == a["id"] else stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(b, c, a), "it is tried ahead of newer ones once")
        self.assertEqual(len(self.queued()), 1)

    def test_a_firewall_post_without_an_older_one_goes_by_its_number(self):
        posts = self.firewall_post(1), self.queue_post(1, 2), self.firewall_post(3), self.queue_post(1, 4)
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(*posts))

    def test_another_new_post_goes_before_a_firewall_backlog(self):
        old = [self.firewall_post(n) for n in (1, 2)]
        for name in self.queued():
            open(os.path.join(self.state, "queue", name.replace(".json", ".tried")), "w").close()
        fresh, new = self.firewall_post(3), []

        def answer(e, p):
            if p["id"] == old[0]["id"]:
                new.append(self.queue_post(1, 4))
            return stored(e, p["id"])
        self.rx.answer = answer
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(old[0], new[0], old[1], fresh))

    def test_a_firewall_post_another_run_sends_goes_first(self):
        a, b, c = self.firewall_post(1), self.firewall_post(2), self.queue_post(1, 3)
        gate = threading.Event()
        self.addCleanup(gate.set)

        def answer(e, p):
            if p["id"] == a["id"]:
                gate.wait(60)
            return stored(e, p["id"])
        self.rx.answer = answer
        holder = self.start("events")
        self.wait_for("the first is on its way", lambda: self.order() == self.ids(a))
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a, c))
        gate.set()
        self.assertEqual(holder.wait(timeout=120), 0, self.log())
        self.assertEqual(self.order(), self.ids(a, c, b), "the run that had the first sends the second")

    def test_a_firewall_post_refused_or_unreadable_keeps_no_newer_one_back(self):
        a, b = self.firewall_post(1, host="old"), self.firewall_post(2)
        self.rx.answer = lambda e, p: (403, b"") if p["host"] == "old" else stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), self.ids(a, b))
        self.rx.requests.clear()
        os.chmod(os.path.join(self.state, "queue", self.queued()[0]), 0)
        c = self.firewall_post(3)
        self.run_sender("events", code=1)
        self.assertEqual(self.order(), self.ids(c))

    def test_the_halves_of_a_firewall_post_are_firewall_posts(self):
        post = self.queue_post(2, 1, kind="firewall")
        self.rx.answer = lambda e, p: refused(413) if p["id"] == post["id"] else stored(e, p["id"])
        self.run_sender("events")
        self.assertEqual([i.startswith("firewall-") for i in self.order()], [True] * 3)
        self.assertEqual(self.queued(), [])

    def test_a_post_that_cannot_be_read_keeps_no_newer_one_back(self):
        self.queue_post(1, 1)
        bad, = self.queued()
        os.chmod(os.path.join(self.state, "queue", bad), 0)
        good = self.queue_post(1, 2)
        self.run_sender("events", code=1)
        self.assertEqual(self.order(), [good["id"]])
        self.assertEqual(self.queued(), [bad])

    def test_a_refused_name_holds_up_no_other_ones_posts(self):
        # Two posts queued under a name kvakk refuses, and one under none.
        old = [self.queue_post(1, n, host=h) for n, h in ((1, "old"), (2, "OLD"), (3, ""))]
        self.rx.answer = lambda e, b: (403, b"") if b["host"] != "server-01" else stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), [p["id"] for p in old], "each once ahead of the backlog")
        self.assertEqual(len(self.marks()), 3)
        stuck = self.queued()
        self.rx.requests.clear()
        good = [self.queue_post(1, n) for n in (4, 5)]
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender("events")
        self.rx.requests.clear()
        self.rx.answer = lambda e, b: (403, b"") if b["host"] != "server-01" else stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual(self.order(), [p["id"] for p in (old[0], old[2], *good)], "one request for each refused name")
        self.assertEqual(self.queued(), stuck)
        # Once kvakk takes the name, they go by themselves.
        self.rx.requests.clear()
        self.rx.answer = lambda e, b: stored(e, b["id"])
        self.run_sender("events")
        self.assertEqual((self.order(), self.queued()), ([p["id"] for p in old], []))

    def test_a_mark_without_its_post_goes_and_other_files_stay(self):
        post = self.queue_post(1, 5)
        queue = os.path.join(self.state, "queue")
        for name in ("000000000003-events-gone.tried", "notes.tried", "notes.json"):
            open(os.path.join(queue, name), "w").close()
        self.run_sender("events")
        self.assertEqual(self.order(), [post["id"]])
        self.assertEqual(sorted(os.listdir(queue)), ["notes.json", "notes.tried"])
        self.assertIn("unexpected file", self.log())

    def test_a_mark_that_cannot_be_made_stops_nothing(self):
        a, b = self.queue_post(1, 1), self.queue_post(1, 2)
        queue = os.path.join(self.state, "queue")
        self.rx.answer = lambda e, b: (503, b"")
        os.chmod(queue, 0o555)
        try:
            self.run_sender("events")
        finally:
            os.chmod(queue, 0o755)
        self.assertEqual(self.order(), [a["id"], b["id"]], "each once a run")
        self.assertEqual((len(self.queued()), self.marks()), (2, []))
        self.assertIn("as tried" if EXE else "mark of", self.log())

    def test_a_refused_post_without_a_mark_is_tried_once_a_run(self):
        # A periodic run drains twice.
        post = self.queue_post(1, 1, host="old")
        queue = os.path.join(self.state, "queue")
        self.rx.answer = lambda e, b: (403, b"") if b["host"] == "old" else stored(e, b["id"])
        os.chmod(queue, 0o555)
        try:
            self.run_sender()
        finally:
            os.chmod(queue, 0o755)
        self.assertEqual((self.order()[1:], self.marks()), ([post["id"]], []))

    def test_either_sender_honours_the_other_ones_mark(self):
        if not EXE:
            self.skipTest("the compiled sender is built on the --exe pass")
        ps = [PWSH, "-NoProfile", "-NonInteractive", "-File", SENDER, "-Mode", "events"]
        exe = [SENDER_EXE, "events"]
        for first, second in ((ps, exe), (exe, ps)):
            a = self.queue_post(1, 2)
            self.heartbeat_stuck()
            self.rx.answer = lambda e, b: (503, b"")
            self.assertEqual(self.start(cmd=first).wait(timeout=120), 0, self.log())
            self.assertEqual(self.order(), [a["id"], "h" * 8])
            self.rx.requests.clear()
            self.assertEqual(self.start(cmd=second).wait(timeout=120), 0, self.log())
            self.assertEqual(self.order(), ["h" * 8])
            self.tearDown()
            self.setUp()

    @waits(32)
    def test_lock_contention_waits_and_gives_up(self):
        """A capture lock held elsewhere (EWOULDBLOCK here, a sharing
        violation on Windows) is contention, not an error: the periodic
        run waits its 30 s, then captures nothing and still drains."""
        import fcntl
        with open(os.path.join(self.state, "capture.lock"), "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            started = time.monotonic()
            self.run_sender("periodic")
            self.assertGreater(time.monotonic() - started, 30)
        self.assertIn("capture.lock held by another run", self.log())
        self.assertNotIn("run failed", self.log())


class Tailnet(Base):
    """The tailnet route: no Authorization, no token, plain HTTP, and the
    host from config.json or else the node's own tailnet name."""

    def setUp(self):
        super().setUp()
        os.remove(os.path.join(self.state, "token"))

    def name_file(self):
        try:
            with open(os.path.join(self.state, "tailnet-host.json")) as f:
                return json.load(f)
        except FileNotFoundError:
            return None

    def run_sender(self, mode="periodic", code=0):
        self.before = len(self.rx.requests)
        return super().run_sender(mode, code)

    def fresh(self):
        """The last run's fresh heartbeat: its first request, ahead of the
        queued posts it drains."""
        return json.loads(self.rx.requests[self.before][1])

    def test_configured_host_posts_directly_without_a_token(self):
        proxy = self.use_proxy()
        self.config(tailnet=True)
        self.run_sender()
        (endpoint, data, auth), = self.rx.requests
        self.assertEqual((endpoint, auth, json.loads(data)["host"]), ("heartbeat", None, "server-01"))
        self.assertEqual((proxy.requests, proxy.tunnels), ([], []))
        self.assertIsNone(self.name_file(), "a configured host never touches the automatic name")

    def test_unpinned_node_sends_its_first_label_and_keeps_it_once_stored(self):
        self.config(tailnet=True, host=ABSENT)
        self.tailnet_name("Win-Node-7.tail-abc.ts.net.")
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender()
        self.assertEqual(self.fresh()["host"],"win-node-7")
        self.assertEqual(self.name_file(), {"name": "win-node-7", "confirmed": False})
        # Unconfirmed: kvakk may have it all the same, so neither a rename nor
        # a CLI that cannot answer changes it.
        self.tailnet_name("renamed.tail-abc.ts.net.")
        self.run_sender()
        self.assertEqual(self.fresh()["host"],"win-node-7")
        self.tailscale("1.80.3\n")
        self.run_sender()
        self.assertEqual(self.fresh()["host"],"win-node-7")
        # The first stored post confirms the name it carried.
        self.rx.answer = lambda e, b: stored(e, b["id"]) if b["host"] == "win-node-7" else (403, b"")
        self.run_sender()
        self.assertEqual(self.queued(), [])
        self.assertEqual(self.name_file(), {"name": "win-node-7", "confirmed": True})
        # Confirmed: a later rename in the tailnet changes nothing.
        self.tailnet_name("other.tail-abc.ts.net.")
        self.run_sender()
        self.assertEqual(self.fresh()["host"],"win-node-7")
        self.assertTrue(all(a is None for _, _, a in self.rx.requests))

    def bound(self, name):
        """kvakk as it answers a node bound to this name."""
        return lambda e, b: stored(e, b["id"]) if b["host"] == name else (403, b"")

    def keep(self, name, confirmed=False):
        with open(os.path.join(self.state, "tailnet-host.json"), "w") as f:
            json.dump({"name": name, "confirmed": confirmed}, f)

    def unpinned(self, name):
        self.config(tailnet=True, host=ABSENT)
        self.tailnet_name(f"{name}.tail-abc.ts.net.")

    def queue_heartbeat(self, number, host):
        post = {"id": f"hb-{number}", "host": host}
        os.makedirs(os.path.join(self.state, "queue"), exist_ok=True)
        with open(os.path.join(self.state, "queue", f"{number:012d}-heartbeat-{post['id']}.json"), "w") as f:
            json.dump(post, f)
        with open(os.path.join(self.state, "queue.counter"), "w") as f:
            f.write(str(number))
        return post

    def test_a_lost_first_answer_and_a_rename_keep_the_bound_name(self):
        for cli in ("renamed", None):
            self.unpinned("first")
            self.rx.answer = lambda e, b: "drop"
            self.run_sender()
            if cli:
                self.tailnet_name(f"{cli}.tail-abc.ts.net.")
            else:
                self.tailscale(None)
            self.rx.answer = self.bound("first")
            self.records("Security", [event("Security", 5, 1102)])
            self.run_sender()
            self.assertEqual({b["host"] for b in self.rx.bodies()}, {"first"})
            self.assertEqual(len(self.rx.events()), 1)
            self.assertEqual((self.queued(), self.name_file()), ([], {"name": "first", "confirmed": True}))
            self.tearDown()
            self.setUp()

    def test_a_run_killed_before_the_first_answer_leaves_the_post_that_was_sent(self):
        self.unpinned("first")
        self.rx.answer = lambda e, b: "stall"
        p = self.start()
        deadline = time.monotonic() + 60
        while not self.rx.requests:
            self.assertLess(time.monotonic(), deadline, self.log())
            time.sleep(0.02)
        p.kill()
        p.wait()
        name, = self.queued()
        with open(os.path.join(self.state, "queue", name), "rb") as f:
            self.assertEqual(f.read(), self.rx.requests[0][1])

    def test_a_refused_name_is_given_up_for_the_nodes_new_one(self):
        self.unpinned("first")
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender()
        old = self.queued()
        self.tailnet_name("renamed.tail-abc.ts.net.")
        self.rx.answer = self.bound("renamed")
        self.records("Security", [event("Security", 5, 1102)])
        self.run_sender()
        self.assertEqual(self.fresh()["host"], "first", "asked before it is given up")
        self.assertEqual([b["host"] for b in self.rx.bodies("events")], ["renamed"], "in the same run")
        self.assertEqual(self.name_file(), {"name": "renamed", "confirmed": True})
        self.assertEqual(self.queued()[:1], old)
        # The posts under the old name wait for the owner; the others go.
        stuck = self.queued()
        self.records("Security", [event("Security", 5, 1102), event("Security", 6, 1102)])
        self.run_sender()
        self.assertEqual(self.fresh()["host"], "renamed")
        self.assertEqual([e["record"] for e in self.rx.events()], [5, 6])
        self.assertEqual(self.queued(), stuck)
        asked = [b for b in self.rx.bodies()[self.before:] if b["host"] == "first"]
        self.assertEqual(len(asked), 1)

    def test_a_refusal_without_a_rename_changes_nothing(self):
        self.unpinned("first")
        self.rx.answer = lambda e, b: (403, b"")
        self.run_sender()
        self.tailscale(None)
        self.run_sender()
        self.assertEqual(self.name_file(), {"name": "first", "confirmed": False})
        self.assertEqual({b["host"] for b in self.rx.bodies()}, {"first"})

    def test_the_bound_name_is_found_behind_a_refused_one(self):
        # As an older sender left it: stored under one name with the answer
        # lost, then everything under the next.
        self.unpinned("second")
        self.keep("second")
        self.queue_heartbeat(1, "second")
        self.queue_heartbeat(2, "first")
        self.rx.answer = self.bound("first")
        self.run_sender()
        self.assertEqual(self.name_file(), {"name": "first", "confirmed": True})
        self.records("Security", [event("Security", 5, 1102)])
        self.run_sender()
        self.assertEqual(self.fresh()["host"], "first")
        self.assertEqual(len(self.rx.events()), 1)
        self.assertNotIn("000000000002-heartbeat-hb-2.json", self.queued())
        self.assertIn("000000000001-heartbeat-hb-1.json", self.queued())

    def test_a_name_another_run_confirms_meanwhile_is_the_next_posts(self):
        self.unpinned("second")
        self.keep("second")
        self.records("Security", [event("Security", 5, 1102)])
        self.rx.answer = self.bound("first")
        p = self.held(1)
        self.keep("first", True)
        self.go_on(p, 1)
        self.assertEqual({b["host"] for b in self.rx.bodies("events")}, {"first"})
        self.assertEqual((len(self.rx.events()), self.queued()), (1, []))

    @waits(4)
    def test_a_post_stays_until_the_name_it_confirms_is_on_disk(self):
        self.unpinned("first")
        self.rx.answer = lambda e, b: (503, b"")
        self.run_sender()
        self.records("Security", [event("Security", 5, 1102)])
        self.queue_heartbeat(2, "other")
        self.rx.answer = lambda e, b: stored(e, b["id"]) if b["host"] == "first" else refused(400)
        # The run's first renames publish the queue's counter and the heartbeat;
        # the next is the confirmation, tried three times.
        p = self.start(cmd=[STRACE, "-f", "-qq", "-o", os.devnull,
                            "-e", "inject=rename,renameat,renameat2:when=3..5:error=EACCES", *sender_cmd("periodic")])
        self.assertEqual(p.wait(timeout=120), 0, self.log())
        self.assertIn("not confirmed", self.log())
        self.assertEqual(self.name_file(), {"name": "first", "confirmed": False})
        self.assertEqual(len(self.queued()), 3, "both heartbeats and the event")
        self.assertEqual(len(self.rx.events()), 1, "sent all the same")
        self.assertEqual(len(self.rejected()), 1, "and what is behind them went")
        self.run_sender()
        self.assertEqual((self.queued(), self.name_file()), ([], {"name": "first", "confirmed": True}))

    @waits(4)
    def test_a_name_file_that_cannot_be_used_is_not_taken_for_absent(self):
        self.unpinned("second")
        path = os.path.join(self.state, "tailnet-host.json")
        for text in ("{", '{"name":"first","confirmed":1}', '{"name":"-","confirmed":true}'):
            with open(path, "w") as f:
                f.write(text)
            self.run_sender("events", code=1)
            with open(path) as f:
                self.assertEqual(f.read(), text)
        self.assertIn("tailnet-host.json", self.log())
        self.assertEqual((self.rx.requests, self.queued()), ([], []))

    def test_no_usable_name_fails_the_run_and_sends_nothing(self):
        self.config(tailnet=True, host=ABSENT)
        for dns in ("", "-bad.tail-abc.ts.net.", "under_score.ts.net.", "a" * 64 + ".ts.net."):
            self.tailnet_name(dns)
            self.run_sender(code=1)
        self.tailscale(None)
        self.run_sender(code=1)
        self.assertEqual((self.rx.requests, self.queued()), ([], []))
        self.assertIn("no tailnet name", self.log())

    def test_tailnet_needs_plain_http_and_a_boolean(self):
        self.config(tailnet=True, url="https://127.0.0.1:1/v1/")
        self.run_sender(code=1)
        self.config(tailnet="yes")
        self.run_sender(code=1)
        self.assertEqual(self.rx.requests, [])


class OperatorContract(unittest.TestCase):
    """What the operator's deploy reads from these files, as it reads it."""

    def test_version_line(self):
        import re
        with open(SENDER, encoding="utf-8") as f:
            lines = [x for x in f.read().splitlines() if re.match(r"^\$ReporterVersion = '[0-9.]+'", x)]
        self.assertEqual(lines, [f"$ReporterVersion = '{REPORTER_VERSION}'"])

    def test_example_selects_exactly_the_firewall_operations(self):
        import re
        with open(os.path.join(HERE, "config.example.json"), encoding="utf-8") as f:
            selected = json.load(f)["channels"][FIREWALL]
        # Read the receiver's match arms. Fail if their form changes,
        # rather than silently checking only a subset.
        with open(os.path.join(ROOT, "src", "settings.rs"), encoding="utf-8") as f:
            operation = f.read().split("impl FirewallOperation {", 1)[1]
        arms = operation.split("fn from_id(", 1)[1].split("match id {", 1)[1].split("}", 1)[0]
        self.assertRegex(
            arms, r"^\s*(?:[0-9 |]+=> Some\(Self::\w+(?:\(RuleOperation::\w+\))?\),\s*)+_ => None,\s*$")
        # A number the receiver does not know would alert at critical.
        self.assertEqual(sorted(map(int, re.findall(r"[0-9]+", arms))), sorted(selected))

    def test_subscription_shape(self):
        import xml.dom.minidom
        with open(os.path.join(HERE, "subscription.xml"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("<!DOCTYPE", text)
        doc = xml.dom.minidom.parseString(text)
        root = doc.documentElement
        self.assertEqual((root.tagName, root.attributes.length, root.namespaceURI), ("QueryList", 0, None))
        kids = [n for n in root.childNodes if n.nodeType == n.ELEMENT_NODE]
        self.assertEqual([k.tagName for k in kids], ["Query"])
        query = kids[0]
        self.assertEqual(dict(query.attributes.items()), {"Id": "0"})
        selects = [n for n in query.childNodes if n.nodeType == n.ELEMENT_NODE]
        self.assertTrue(selects)
        with open(os.path.join(HERE, "config.example.json"), encoding="utf-8") as f:
            channels = set(json.load(f)["channels"])
        for s in selects:
            self.assertEqual(s.tagName, "Select")
            self.assertEqual(list(s.attributes.keys()), ["Path"])
            self.assertTrue(all(c.nodeType == c.TEXT_NODE for c in s.childNodes), "plain query text")
            self.assertIn(s.getAttribute("Path"), channels, "a channel the config reads")
        for n in doc.getElementsByTagName("*"):
            self.assertIsNone(n.namespaceURI)
            self.assertNotIn(":", n.tagName)


class Subscription(unittest.TestCase):
    """subscription.xml's queries, evaluated by .NET's XPath on events with
    their namespace removed. The native Event Log engine is the Windows
    acceptance run's to check."""

    def test_selects(self):
        def ev(channel, number, fields=()):
            return event(channel, 1, number, fields)["xml"].replace(f' xmlns="{NS}"', "")
        cases = [
            (ev(DEFENDER, 1116), True), (ev(DEFENDER, 5007), True), (ev(DEFENDER, 2000), False),
            (ev("Security", 1116), False), (ev("Security", 1102), True),
            (ev("Security", 4624, [("LogonType", "10")]), True),
            (ev("Security", 4624, [("LogonType", "3")]), False),
            (ev("Security", 4624, [("LogonType", "7")]), False),
            (ev("System", 104), True), (ev("System", 7036), False),
            (ev(FIREWALL, 2004), False), (ev(SYSMON, 11), False),
            (ev(SYSMON, 1, [("OriginalFileName", "MSBuild.exe")]), True),
            (ev(SYSMON, 1, [("ParentImage", "C:\\Windows\\System32\\inetsrv\\w3wp.exe"),
                            ("OriginalFileName", "pwsh.dll")]), True),
            (ev(SYSMON, 1, [("ParentImage", "C:\\Windows\\System32\\svchost.exe"),
                            ("OriginalFileName", "pwsh.dll")]), False),
        ]
        root = os.path.join(ROOT, ".test-scratch", f"windows-subscription-{uuid.uuid4().hex}")
        os.makedirs(root)
        try:
            cases_path = os.path.join(root, "cases.json")
            with open(cases_path, "w") as f:
                json.dump([c for c, _ in cases], f)
            env = dict(os.environ, NO_COLOR="1", KVAKK_CASES=cases_path)
            r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", SUBSCRIPTION],
                               capture_output=True, text=True, timeout=120, check=False, env=env)
        finally:
            shutil.rmtree(root)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(), [str(w).lower() for _, w in cases])


def preflight():
    """pwsh of an accepted line, the analyzer at its pinned version, every
    file parsed and analysed (test/preflight.ps1), and strace able to kill.
    Returns what is wrong, "" if nothing. Any failure here fails the gate;
    nothing is skipped."""
    env = dict(os.environ, POWERSHELL_TELEMETRY_OPTOUT="1", POWERSHELL_UPDATECHECK="Off")
    env.update(NO_COLOR="1", KVAKK_ANALYZER=ANALYZER_VERSION)
    r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", PREFLIGHT],
                       capture_output=True, text=True, timeout=600, check=False, env=env)
    lines = r.stdout.strip().splitlines()
    if r.returncode != 0 or not lines or not lines[-1].startswith("preflight ok"):
        return f"preflight failed, exit {r.returncode}\n{r.stdout}{r.stderr}"
    return strace_kills()


def strace_kills():
    """The split-kill case kills the sender at an unlink through strace's
    signal injection: strace must be on PATH and able to do it here. The
    probe's victim unlinks by full path, as .NET's File.Delete does; not
    rm, since uutils rm unlinks relative to the parent directory's fd,
    which strace's -P filter does not match. Returns what is wrong, "" if
    nothing."""
    root = os.path.join(ROOT, ".test-scratch", f"windows-strace-{uuid.uuid4().hex}")
    os.makedirs(root)
    try:
        victim = os.path.join(root, "victim")
        open(victim, "w").close()
        try:
            r = subprocess.run([STRACE, "-f", "-qq", "-o", os.devnull, "-P", victim, "-e", "trace=unlink,unlinkat",
                                "-e", "inject=unlink,unlinkat:signal=KILL",
                                sys.executable, "-I", "-c", "import os, sys; os.unlink(sys.argv[1])", victim],
                               capture_output=True, text=True, timeout=60, check=False)
        except FileNotFoundError:
            return "strace not found: the split-kill case needs it on PATH"
        if r.returncode not in KILLED or not os.path.exists(victim):
            return f"strace cannot kill at an unlink here: exit {r.returncode} {r.stderr}"
        return ""
    finally:
        shutil.rmtree(root)


def runnable():
    """What the cases cannot start without: this pass's sender. Returns what
    is wrong, "" if nothing."""
    if EXE:
        if not os.access(SENDER_EXE, os.X_OK):
            return f"{SENDER_EXE} not found: brokkr check builds it before this suite"
        return ""
    if not os.access(PWSH, os.X_OK):
        return (f"{PWSH} not found: install a release of a PowerShell line that "
                "reporters/windows/powershell-lines.psd1 accepts there")
    return ""


class Recording(unittest.TestResult):
    """What one case reported, kept to be told to the real result in one
    piece, since unittest's results are not made for several threads."""

    def __init__(self):
        super().__init__()
        self.calls = []

    def replay(self, result):
        for name, args in self.calls:
            getattr(result, name)(*args)


def recorder(name):
    return lambda self, *args: self.calls.append((name, args))


for _name in ("startTest", "stopTest", "addSuccess", "addFailure", "addError", "addSkip", "addExpectedFailure",
              "addUnexpectedSuccess", "addSubTest", "addDuration"):
    setattr(Recording, _name, recorder(_name))


class Concurrent(unittest.TestSuite):
    """Every case below this suite, each in a thread of its own: one for every
    second processor, which leaves room for what else a check runs and still
    ends well inside the longest wait, and one more for each case that mostly
    waits. Class and module fixtures are not run; the cases have none,
    sharing nothing."""

    def cases(self):
        for t in self:
            if isinstance(t, Concurrent):
                yield from t.cases()
            else:
                yield t

    @staticmethod
    def one(case):
        recording = Recording()
        case.run(recording)
        return recording

    def run(self, result, debug=False):
        def wait(case):
            return getattr(getattr(case, case._testMethodName), "waits", 0)
        cases = sorted(self.cases(), key=wait, reverse=True)
        width = max(4, (os.process_cpu_count() or 1) // 2) + sum(wait(c) > 0 for c in cases)
        pool = concurrent.futures.ThreadPoolExecutor(width)
        try:
            for done in concurrent.futures.as_completed([pool.submit(self.one, c) for c in cases]):
                done.result().replay(result)
                if result.shouldStop:
                    break
        finally:
            pool.shutdown(cancel_futures=True)
        return result


class Loader(unittest.TestLoader):
    suiteClass = Concurrent


if EXE:
    # Files, not behaviour: the PowerShell pass covers them.
    del OperatorContract, Subscription


def both():
    """The two passes beside each other, each in a process of its own: they
    share nothing, and each mostly waits. What both print follows, one pass
    after the other."""
    script = [sys.executable, "-B", os.path.abspath(__file__)]
    passes = [subprocess.Popen(script + extra, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
              for extra in ([], ["--exe"])]
    with concurrent.futures.ThreadPoolExecutor(len(passes)) as pool:
        outputs = list(pool.map(lambda p: p.communicate()[0], passes))
    for output in outputs:
        print(output, end="")
    if any(p.returncode != 0 for p in passes):
        return 1
    print("windows reporter and sender tests ok")
    return 0


def main():
    if "--both" in sys.argv[1:]:
        return both()
    problem = runnable()
    if problem:
        print(problem)
        return 1
    argv = [sys.argv[0]] + [a for a in sys.argv[1:] if a != "--exe"]
    with concurrent.futures.ThreadPoolExecutor(1) as beside:
        gate = beside.submit(strace_kills if EXE else preflight)
        result = unittest.main(argv=argv, exit=False, verbosity=1, testLoader=Loader()).result
        problem = gate.result()
    if problem:
        print(problem)
        return 1
    if not result.wasSuccessful() or result.testsRun == 0:
        return 1
    print("windows sender tests ok" if EXE else "windows reporter tests ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
