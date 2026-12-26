#!/usr/bin/env python3
"""Tests of the Linux reporter against a test receiver on loopback.

The test receiver answers as a script tells it to, kvakk's way or a proxy's,
and records every request. scripts/session.py local runs the same hooks
against the real kvakk binary. Scratch files live under .test-scratch/ at
the repository root. Prints "linux reporter tests ok" as its last line when
every test passed.
"""

import http.server
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)

import kvakk_linux as kl  # noqa: E402

TOKEN = "ab" * 32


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
    """Answers each request with `answer(endpoint, body)` -> (status, bytes)."""

    def __init__(self):
        self.requests = []
        self.answer = lambda endpoint, body: stored(endpoint, body["id"])
        self.delay = 0.0
        self.drip = 0.0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                data = self.rfile.read(int(self.headers["Content-Length"]))
                endpoint = self.path.removeprefix("/v1/")
                outer.requests.append((endpoint, data, self.headers.get("Authorization")))
                time.sleep(outer.delay)
                status, answer, *length = outer.answer(endpoint, json.loads(data))
                self.send_response(status)
                self.send_header("Content-Length", str(length[0] if length else len(answer)))
                self.end_headers()
                if outer.drip:
                    try:
                        for byte in answer:
                            self.wfile.write(bytes([byte]))
                            self.wfile.flush()
                            time.sleep(outer.drip)
                    except BrokenPipeError:
                        pass  # the client gave up, as it should
                else:
                    self.wfile.write(answer)
                self.close_connection = True

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.server.block_on_close = False
        self.port = self.server.server_address[1]
        # shutdown() waits out the poll interval, whose default of half a
        # second was most of this suite's time, once per test.
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01},
                         daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def bodies(self, endpoint=None):
        return [json.loads(d) for e, d, _ in self.requests if endpoint in (None, e)]


class Base(unittest.TestCase):
    def setUp(self):
        self.root = os.path.join(ROOT, ".test-scratch", f"linux-reporter-{uuid.uuid4().hex}")
        os.makedirs(self.root)
        self.rx = Receiver()
        self.cfg = kl.Config({
            "url": f"http://127.0.0.1:{self.rx.port}",
            "host": "server-01",
            "token": TOKEN,
            "state": os.path.join(self.root, "state"),
            "zpool": [],
        })
        retry = patch.object(kl, "READ_RETRY", 0)
        retry.start()
        self.addCleanup(retry.stop)
        self.spool = kl.Spool(self.cfg.state)

    def tearDown(self):
        self.rx.close()
        shutil.rmtree(self.root)

    def queued(self):
        return kl.Spool.entries(self.spool.queue)

    def rejected(self):
        return kl.Spool.entries(self.spool.rejected)

    def fake_zpool(self, lines, code=0):
        script = os.path.join(self.root, "zpool.py")
        with open(script, "w") as f:
            f.write(f"import sys\nsys.stdout.write({lines!r})\nsys.exit({code})\n")
        self.cfg.zpool = [sys.executable, script]


ZED_ENV = {
    "ZEVENT_CLASS": "resource.fs.zfs.statechange",
    "ZEVENT_EID": "42",
    "ZEVENT_TIME_SECS": "1765400000",
    "ZEVENT_TIME_NSECS": "5",
    "ZEVENT_POOL": "tank",
    "ZEVENT_POOL_GUID": "0xA7BE321F4F603BAF",  # ZED's 0x%.16llX, from a real host
    "ZEVENT_VDEV_PATH": "/dev/disk/by-id/test-disk-1",
    "ZEVENT_VDEV_STATE_STR": "DEGRADED",
}


class Config(unittest.TestCase):
    def test_http_only_to_loopback(self):
        base = {"host": "h", "token": TOKEN}
        kl.Config(dict(base, url="https://kvakk.example.org"))
        kl.Config(dict(base, url="http://[::1]:8080"))
        for url in ("http://kvakk.example.org", "http://localhost:8080", "ftp://x",
                    "https://kvakk.example.org/v1/"):
            with self.assertRaises(kl.ConfigError, msg=url):
                kl.Config(dict(base, url=url))

    def test_token_host_is_a_dns_label(self):
        base = {"token": TOKEN, "url": "https://kvakk.example.org"}
        kl.Config(dict(base, host="S" * 63))
        for host in (None, "", 1, "server_01", "-server", "server-", "a" * 64, "a.b"):
            with self.assertRaises(kl.ConfigError, msg=host):
                kl.Config(dict(base, host=host))
        with self.assertRaises(kl.ConfigError):
            kl.Config(base)

    def test_filesystems_checked(self):
        base = {"host": "h", "token": TOKEN, "url": "https://kvakk.example.org"}
        with self.assertRaises(kl.ConfigError):
            kl.Config(dict(base, filesystems=["/", "/"]))
        with self.assertRaises(kl.ConfigError):
            kl.Config(dict(base, filesystems=[f"/m{i}" for i in range(101)]))
        # Bounded as sent: a control character takes six bytes there.
        long = ["/" + "\x01" * 1000 + str(i) for i in range(30)]
        with self.assertRaises(kl.ConfigError):
            kl.Config(dict(base, filesystems=long))
        kl.Config(dict(base, filesystems=long[:20]))

    def test_zpool_checked(self):
        base = {"host": "h", "token": TOKEN, "url": "https://kvakk.example.org"}
        self.assertFalse(kl.Config(base).pools_expected)
        self.assertTrue(kl.Config(dict(base, zpool=["zpool"])).pools_expected)
        kl.Config(dict(base, zpool=[]))
        for bad in ("zpool", [""], [1]):
            with self.assertRaises(kl.ConfigError, msg=bad):
                kl.Config(dict(base, zpool=bad))


class Tailnet(Base):
    def config(self, **options):
        return kl.Config(dict({
            "url": f"http://127.0.0.1:{self.rx.port}",
            "tailnet": True,
            "state": self.cfg.state,
            "zpool": self.cfg.zpool,
        }, **options))

    def run_reporter(self, cfg, mode):
        with patch.object(kl, "load_config", return_value=cfg):
            return kl.main(["kvakk_linux.py", mode])

    def test_route_config_and_pin(self):
        for options in ({"tailnet": "true"}, {"url": "https://receiver.example"},
                        {"host": "-invalid"}, {"host": None}):
            with self.assertRaises(kl.ConfigError):
                self.config(**options)
        self.config(url="http://100.64.0.1:8443")
        with patch.object(kl, "tailnet_candidate") as candidate:
            self.assertEqual(self.run_reporter(self.config(host="pinned", token=TOKEN),
                                               "smartd"), 0)
            candidate.assert_not_called()
        self.assertIsNone(self.rx.requests[-1][2])
        self.assertEqual(self.rx.bodies()[-1]["host"], "pinned")

    def test_candidate_grammar(self):
        for dns, expected in (("NODE-01.example.", "node-01"), ("a" * 63, "a" * 63),
                              ("a" * 64, None), ("-node", None), ("node-", None),
                              ("node_name", None), ("\u212a.example", None)):
            status = json.dumps({"Self": {"DNSName": dns}}).encode()
            with patch.object(kl.subprocess, "run", return_value=subprocess.CompletedProcess(
                    [], 0, stdout=status)) as run:
                self.assertEqual(kl.tailnet_candidate(), expected)
                self.assertEqual(run.call_args.args[0],
                                 ["tailscale", "status", "--json", "--peers=false"])

    def test_no_name_fails_before_capture(self):
        with patch.object(kl, "tailnet_candidate", return_value=None):
            self.assertEqual(self.run_reporter(self.config(), "smartd"), 1)
        self.assertEqual(self.queued(), [])
        self.assertEqual(self.rx.requests, [])

    def test_lost_answer_keeps_first_name_across_rename(self):
        self.rx.answer = lambda endpoint, body: (200, b'{"ok":true}')
        with patch.object(kl, "tailnet_candidate", return_value="first"):
            self.assertEqual(self.run_reporter(self.config(), "smartd"), 0)
        original = self.rx.requests[0][1]
        self.rx.answer = lambda endpoint, body: stored(endpoint, body["id"])
        with patch.object(kl, "tailnet_candidate", return_value="renamed") as lookup:
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 0)
            lookup.assert_not_called()
        self.assertEqual(self.rx.requests[-1][1], original)
        self.assertEqual([b["host"] for b in self.rx.bodies()], ["first"] * 3)
        self.assertEqual(self.queued(), [])
        self.assertEqual(kl.read_tailnet_name(self.spool.name_path), ("first", True))
        self.assertTrue(all(auth is None for _, _, auth in self.rx.requests))

    def test_interrupted_heartbeat_survives_and_is_not_sent_concurrently(self):
        send = kl.send

        def interrupt(cfg, endpoint, data, limit):
            queued, = self.queued()
            with self.assertRaises(BlockingIOError):
                self.spool.read(queued)
            kl.deliver(cfg, self.spool, self.spool.send_lock(0), 10)
            send(cfg, endpoint, data, limit)
            raise KeyboardInterrupt

        with patch.object(kl, "tailnet_candidate", return_value="first"), \
                patch.object(kl, "send", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.run_reporter(self.config(), "heartbeat")
        original = self.rx.requests[0][1]
        self.assertEqual(self.spool.read(self.queued()[0]), original)
        with patch.object(kl, "tailnet_candidate", return_value="renamed") as lookup:
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 0)
            lookup.assert_not_called()
        self.assertEqual(self.rx.requests[-1][1], original)
        self.assertEqual(self.queued(), [])

    def test_only_refused_candidate_changes_and_old_bytes_can_confirm(self):
        self.rx.answer = lambda endpoint, body: refused(403)
        with patch.object(kl, "tailnet_candidate", side_effect=["first", "second"]):
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 1)
        self.assertEqual(kl.read_tailnet_name(self.spool.name_path), ("second", False))
        first = self.rx.requests[0][1]
        self.rx.answer = lambda e, b: stored(e, b["id"]) if b["host"] == "first" else refused(403)
        with patch.object(kl, "tailnet_candidate", return_value="second"):
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 1)
        self.assertEqual(self.rx.requests[-1][1], first)
        self.assertEqual(kl.read_tailnet_name(self.spool.name_path), ("first", True))
        second = self.rx.requests[1][1]
        self.spool.add("linux", kl.encode(kl.envelope(self.config(host="first"))), tried=True)
        with patch.object(kl, "tailnet_candidate") as lookup:
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 0)
            lookup.assert_not_called()
        self.assertEqual([b["host"] for b in self.rx.bodies()[-3:]], ["first", "second", "first"])
        remaining, = self.queued()
        self.assertEqual(self.spool.read(remaining), second)

    def test_overlapping_lookup_cannot_replace_a_published_name(self):
        def slow_lookup():
            with patch.object(kl, "tailnet_candidate", return_value="winner"):
                self.spool.capture(cfg, "linux", kl.envelope(cfg))
            return "stale"

        cfg = self.config()
        with patch.object(kl, "tailnet_candidate", side_effect=slow_lookup):
            kl.hook(cfg, kl.smartd_event({}))
        self.assertEqual([b["host"] for b in self.rx.bodies()], ["winner", "winner"])

    def test_unusable_name_file_stops_capture(self):
        for data in (b"{", b'{"name":"node"}', b'{"name":"node","confirmed":1}'):
            self.spool._write(self.spool.name_path, data)
            with patch.object(kl, "tailnet_candidate") as lookup:
                self.assertEqual(self.run_reporter(self.config(), "smartd"), 1)
                lookup.assert_not_called()
        self.assertEqual(self.queued(), [])
        self.assertEqual(self.rx.requests, [])

    def test_confirmation_failure_keeps_post(self):
        write = kl.Spool._write

        def fail(spool, path, data):
            if path == spool.name_path and json.loads(data)["confirmed"]:
                raise OSError("disk full")
            write(spool, path, data)

        with patch.object(kl, "tailnet_candidate", return_value="node"), \
                patch.object(kl.Spool, "_write", fail):
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 1)
        self.assertEqual(self.spool.read(self.queued()[0]), self.rx.requests[0][1])
        self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 0)
        self.assertEqual(self.queued(), [])

    def test_fresh_heartbeat_confirms_name(self):
        with patch.object(kl, "tailnet_candidate", return_value="node"):
            self.assertEqual(self.run_reporter(self.config(), "heartbeat"), 0)
        path = os.path.join(self.cfg.state, "tailnet-host.json")
        self.assertEqual(kl.read_tailnet_name(path), ("node", True))


class Events(unittest.TestCase):
    def test_zed_event(self):
        e = kl.zed_event(ZED_ENV)
        self.assertEqual(e, {
            "source": "zed", "time": "2025-12-10T20:53:20.000000005Z",
            "class": "resource.fs.zfs.statechange", "eid": 42, "pool": "tank",
            "pool_guid": "12087153559966071727", "vdev_path": "/dev/disk/by-id/test-disk-1",
            "vdev_state": "DEGRADED",
        })

    def test_zed_pool_guid_decimal(self):
        # zpool list -Hp prints this pool as 12087153559966071727 too.
        self.assertEqual(kl.pool_guid("0xa7be321f4f603baf"), "12087153559966071727")
        self.assertEqual(kl.pool_guid("0x0000000000000001"), "1")
        with patch.object(kl, "warn") as warned:
            for odd in ("0x", "0x1g", "123", "0x10000000000000000"):
                self.assertEqual(kl.pool_guid(odd), odd, odd)
            self.assertEqual(warned.call_count, 4)

    def test_real_scrub_finish(self):
        # A scrub_finish as ZED 2.4.5 exported it: no vdev fields.
        e = kl.zed_event({
            "ZEVENT_CLASS": "sysevent.fs.zfs.scrub_finish", "ZEVENT_EID": "23",
            "ZEVENT_TIME_SECS": "1797595057", "ZEVENT_TIME_NSECS": "467056123",
            "ZEVENT_POOL": "Apps", "ZEVENT_POOL_GUID": "0xA7BE321F4F603BAF",
            "ZEVENT_POOL_STATE": "0", "ZEVENT_POOL_CONTEXT": "0",
        })
        self.assertEqual(e, {
            "source": "zed", "time": "2026-12-18T11:57:37.467056123Z",
            "class": "sysevent.fs.zfs.scrub_finish", "eid": 23, "pool": "Apps",
            "pool_guid": "12087153559966071727",
        })

    def test_zed_classes_filtered(self):
        for cls, taken in (("sysevent.fs.zfs.scrub_finish", True),
                           ("sysevent.fs.zfs.resilver_finish", True),
                           ("ereport.fs.zfs.checksum", True),
                           ("sysevent.fs.zfs.pool_import", False),
                           ("sysevent.fs.zfs.history_event", False),
                           ("sysevent.fs.zfs.config_sync", False),
                           ("", False)):
            got = kl.zed_event(dict(ZED_ENV, ZEVENT_CLASS=cls))
            self.assertEqual(got is not None, taken, cls)

    def test_zed_empty_fields_left_out_and_eid_required(self):
        e = kl.zed_event({"ZEVENT_CLASS": "sysevent.fs.zfs.scrub_finish", "ZEVENT_EID": "7",
                          "ZEVENT_POOL": ""})
        self.assertEqual(set(e), {"source", "time", "class", "eid"})
        with self.assertRaises(ValueError):
            kl.zed_event({"ZEVENT_CLASS": "sysevent.fs.zfs.scrub_finish"})

    def test_smartd_event(self):
        e = kl.smartd_event({"SMARTD_DEVICE": "/dev/sda", "SMARTD_FAILTYPE": "Health",
                             "SMARTD_MESSAGE": "Device: /dev/sda, FAILED SMART self-check"})
        self.assertEqual((e["source"], e["device"], e["failtype"]), ("smartd", "/dev/sda", "Health"))
        e = kl.smartd_event({"SMARTD_DEVICE": "/dev/sda",
                             "SMARTD_DEVICESTRING": "/dev/sda [megaraid_disk_01]",
                             "SMARTD_FAILTYPE": "Temperature", "SMARTD_MESSAGE": "hot"})
        self.assertEqual(e["device"], "/dev/sda [megaraid_disk_01]")

    def test_timestamp_grammar(self):
        self.assertRegex(kl.timestamp(), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z$")


class Answers(unittest.TestCase):
    post = json.dumps({"id": "p1", "events": [{}]}).encode()
    pair = json.dumps({"id": "p2", "events": [{}, {}]}).encode()
    beat = json.dumps({"id": "h1"}).encode()

    def test_classification(self):
        ok_events = b'{"ok":true,"id":"p1","new":1,"known":0}'
        cases = [
            ("linux", self.post, 200, ok_events, kl.DONE),
            ("linux", self.post, 200, b'{"ok":true,"id":"other"}', kl.KEEP),
            ("linux", self.post, 200, b'{"ok":1,"id":"p1"}', kl.KEEP),
            ("linux", self.post, 200, b"<html>proxy</html>", kl.KEEP),
            ("linux", self.post, 200, b'{"ok":true,"id":"p1","x":{"a":1,"a":2}}', kl.KEEP),
            ("linux", self.post, 400, b'{"ok":false,"refused":"bad"}', kl.REJECT),
            ("linux", self.post, 400, b"Bad Request", kl.KEEP),
            ("linux", self.post, 400, b'{"ok":false,"refused":3}', kl.KEEP),
            ("linux", self.post, 413, b'{"ok":false,"refused":"big"}', kl.REJECT),
            ("linux", self.pair, 413, b'{"ok":false,"refused":"big"}', kl.SPLIT),
            ("linux", self.post, 401, b"", kl.KEEP),
            ("linux", self.post, 403, b'{"ok":false,"refused":"x"}', kl.KEEP),
            ("linux", self.post, 503, b"", kl.KEEP),
            ("linux", self.post, None, None, kl.KEEP),
            ("heartbeat", self.beat, 200,
             b'{"ok":true,"id":"h1","health":"degraded","problems":["x"],"mail_open":[]}', kl.DONE),
            ("heartbeat", self.beat, 200, b'{"ok":true,"id":"h1"}', kl.KEEP),
            ("heartbeat", self.beat, 200,
             b'{"ok":true,"id":"h1","health":"ok","mail_open":["ok"]}', kl.KEEP),
            ("heartbeat", self.beat, 413, b'{"ok":false,"refused":"big"}', kl.REJECT),
        ]
        for endpoint, data, status, answer, want in cases:
            self.assertEqual(kl.classify(endpoint, data, status, answer), want, (status, answer))


class Delivery(Base):
    def test_hook_sends_and_empties_the_queue(self):
        kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        self.assertEqual(self.queued(), [])
        endpoint, data, auth = self.rx.requests[0]
        body = json.loads(data)
        self.assertEqual((endpoint, auth), ("linux", f"Bearer {TOKEN}"))
        self.assertEqual((body["host"], body["sender"]), ("server-01", kl.SENDER))
        self.assertEqual(body["events"], [kl.zed_event(ZED_ENV)])

    def test_unacknowledged_stays_and_is_resent_byte_for_byte(self):
        self.rx.answer = lambda e, b: (502, b"bad gateway")
        kl.hook(self.cfg, kl.smartd_event({"SMARTD_DEVICE": "/dev/sda",
                                           "SMARTD_FAILTYPE": "Health", "SMARTD_MESSAGE": "m"}))
        self.assertEqual(len(self.queued()), 1)
        self.assertTrue(self.queued()[0].endswith(".linux.tried"))
        first = self.rx.requests[0][1]
        self.rx.answer = lambda e, b: stored(e, b["id"])
        kl.deliver(self.cfg, self.spool, self.spool.send_lock(0), 10)
        self.assertEqual(self.rx.requests[1][1], first)
        self.assertEqual(self.queued(), [])

    def test_kvakk_refusal_is_rejected_and_counted(self):
        self.rx.answer = lambda e, b: refused(400) if e == "linux" else stored(e, b["id"])
        kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        self.assertEqual((self.queued(), len(self.rejected())), ([], 1))
        kl.periodic(self.cfg)
        self.assertEqual(self.rx.bodies("heartbeat")[0]["rejected"], 1)

    def test_split_on_413(self):
        post = kl.envelope(self.cfg, events=[{"source": "zed", "n": i} for i in range(5)])
        self.spool.add("linux", kl.encode(post), tried=True)
        self.rx.answer = lambda e, b: refused(413) if len(b["events"]) > 2 else stored(e, b["id"])
        kl.deliver(self.cfg, self.spool, self.spool.send_lock(0), 30)
        self.assertEqual(self.queued(), [])
        sent = self.rx.bodies()
        delivered = [x for b in sent[1:] if len(b["events"]) <= 2 for x in b["events"]]
        self.assertEqual(sorted(x["n"] for x in delivered), list(range(5)))
        self.assertEqual(len({b["id"] for b in sent}), len(sent))

    def test_split_halves_go_before_younger_posts(self):
        big = kl.envelope(self.cfg, events=[{"source": "zed", "n": i} for i in range(4)])
        young = kl.envelope(self.cfg, events=[{"source": "zed", "n": "young"}])
        self.spool.add("linux", kl.encode(big), tried=True)
        self.spool.add("linux", kl.encode(young), tried=True)
        self.rx.answer = lambda e, b: refused(413) if len(b["events"]) > 2 else stored(e, b["id"])
        kl.deliver(self.cfg, self.spool, self.spool.send_lock(0), 30)
        order = [[x["n"] for x in b["events"]] for b in self.rx.bodies()]
        self.assertEqual(order, [[0, 1, 2, 3], [0, 1], [2, 3], ["young"]])

    def test_split_done_again_keeps_a_written_half(self):
        big = kl.envelope(self.cfg, events=[{"source": "zed", "n": i} for i in range(2)])
        name = self.spool.add("linux", kl.encode(big), tried=True)
        seq = name.split(".")[0]
        self.spool.add("linux", b'{"id":"kept"}', sequence=seq + "a")
        kl._split(self.spool, name, kl.encode(big))
        halves = self.queued()
        self.assertEqual(len(halves), 2)
        self.assertEqual(self.spool.read(halves[0]), b'{"id":"kept"}')

    def test_a_truncated_answer_keeps_the_post(self):
        def answer(endpoint, body):
            status, data = stored(endpoint, body["id"])
            return status, data, len(data) + 10
        self.rx.answer = answer
        kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        self.assertEqual(len(self.queued()), 1)

    def test_a_dripping_answer_is_cut_off(self):
        self.rx.drip = 0.5
        started = time.monotonic()
        status, _ = kl.send(self.cfg, "linux", b'{"id":"x"}', limit=2)
        self.assertIsNone(status)
        self.assertLess(time.monotonic() - started, 4)

    def test_queue_resent_oldest_first_and_stops_at_the_first_kept(self):
        posts = [kl.envelope(self.cfg, events=[{"source": "zed", "n": i}]) for i in range(3)]
        for p in posts:
            self.spool.add("linux", kl.encode(p), tried=True)
        self.rx.answer = lambda e, b: (503, b"") if b["events"][0]["n"] == 1 else stored(e, b["id"])
        kl.deliver(self.cfg, self.spool, self.spool.send_lock(0), 30)
        self.assertEqual([b["events"][0]["n"] for b in self.rx.bodies()], [0, 1])
        self.assertEqual(len(self.queued()), 2)

    def test_token_refusal_defers_retries_but_each_new_post_still_goes_once(self):
        self.rx.answer = lambda e, b: refused(403) if b["host"].lower() == "old" else stored(e, b["id"])
        for host, tried in (("OLD", True), ("old", False), ("old", False), ("good", True)):
            self.spool.add("linux", kl.encode(dict(kl.envelope(self.cfg), host=host)), tried=tried)
        kl.deliver(self.cfg, self.spool, self.spool.send_lock(0), 30)
        self.assertEqual([b["host"] for b in self.rx.bodies()], ["old", "old", "good"])
        self.assertEqual(len(self.queued()), 3)

    def test_new_fault_goes_before_a_stuck_head(self):
        stuck = kl.envelope(self.cfg, events=[{"source": "zed", "n": "stuck"}])
        self.spool.add("linux", kl.encode(stuck), tried=True)
        self.rx.answer = lambda e, b: ((403, b"") if b["events"][0].get("n") == "stuck"
                                       else stored(e, b["id"]))
        kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        sent = self.rx.bodies()
        self.assertEqual(sent[0]["events"][0]["class"], "resource.fs.zfs.statechange")
        self.assertEqual(len(sent), 2)
        self.assertEqual(len(self.queued()), 1)

    def test_a_hook_without_the_lock_leaves_its_post_to_the_holder(self):
        lock = self.spool.send_lock(0)
        kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        self.assertEqual((len(self.rx.requests), len(self.queued())), (0, 1))
        kl.deliver(self.cfg, self.spool, lock, 10)
        self.assertEqual((len(self.rx.requests), self.queued()), (1, []))

    def test_handoff_picks_up_a_post_written_during_the_run(self):
        """A post written after the holder's last look at the queue, while it
        still has the lock, gets its first try from that holder once it has
        released it: whoever wrote it found the lock taken and left."""
        deliver_once = kl._deliver_once
        locked = []

        def then_one_more(*args):
            deliver_once(*args)
            if not locked:
                locked.append(self.spool.send_lock(0) is None)
                self.spool.add("linux", kl.encode(kl.envelope(self.cfg, events=[{"source": "zed"}])))

        with patch.object(kl, "_deliver_once", then_one_more):
            kl.hook(self.cfg, kl.zed_event(ZED_ENV))
        self.assertEqual(locked, [True])
        self.assertEqual((len(self.rx.requests), self.queued()), (2, []))

    def test_concurrent_hooks_lose_nothing_and_send_each_once(self):
        self.rx.delay = 0.05
        env = dict(os.environ, KVAKK_LINUX_CONFIG=self.write_config())
        procs = [subprocess.Popen([sys.executable, os.path.join(HERE, "kvakk_linux.py"), "zed"],
                                  env=dict(env, **dict(ZED_ENV, ZEVENT_EID=str(i))))
                 for i in range(8)]
        for p in procs:
            self.assertEqual(p.wait(timeout=60), 0)
        # No drain afterwards: the holders' handoff alone must send them all.
        eids = sorted(b["events"][0]["eid"] for b in self.rx.bodies())
        self.assertEqual(self.queued(), [])
        self.assertEqual(sorted(set(eids)), list(range(8)))
        self.assertEqual(len(eids), 8)

    def write_config(self):
        path = os.path.join(self.root, "linux.toml")
        with open(path, "w") as f:
            f.write(f'url = "{self.cfg.url}"\nhost = "server-01"\ntoken = "{TOKEN}"\n'
                    f'state = "{self.cfg.state}"\n')
        return path

    def test_bytes_that_are_not_utf8_are_still_captured(self):
        env = dict(os.environb, KVAKK_LINUX_CONFIG=self.write_config().encode(),
                   SMARTD_DEVICE=b"/dev/sdb", SMARTD_FAILTYPE=b"Temperature",
                   SMARTD_MESSAGE=b"bad \xff byte")
        r = subprocess.run([sys.executable, os.path.join(HERE, "kvakk_linux.py"), "smartd"],
                           env=env, stdin=subprocess.DEVNULL, check=False)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.rx.bodies("linux")[0]["events"][0]["message"], "bad " + chr(0xFFFD) + " byte")

    def test_smartd_wrapper_shape_through_main(self):
        env = dict(os.environ, KVAKK_LINUX_CONFIG=self.write_config(), SMARTD_DEVICE="/dev/sdb",
                   SMARTD_FAILTYPE="EmailTest", SMARTD_MESSAGE="test")
        r = subprocess.run([sys.executable, os.path.join(HERE, "kvakk_linux.py"), "smartd"],
                           env=env, stdin=subprocess.DEVNULL, check=False)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(self.rx.bodies("linux")[0]["events"][0]["failtype"], "EmailTest")


class Sweep(Base):
    def test_only_stale_reporter_temporaries_in_their_own_directories(self):
        seq = "1".zfill(20)
        for directory, targets in (
            (self.spool.state, ["sequence", "tailnet-host.json"]),
            (self.spool.queue, [seq + "ab.linux.new", seq + ".heartbeat.tried"]),
            (self.spool.rejected, [seq + ".heartbeat.fresh"]),
        ):
            suffix = "." + uuid.uuid4().hex
            old = ["." + name + suffix for name in targets]
            keep = [".keep", ".unrelated" + suffix, ".sequence.bad",
                    "." + seq + ".linux.fresh" + suffix]
            for name in old + keep:
                path = os.path.join(directory, name)
                open(path, "xb").close()
                os.utime(path, (0, 0))
            recent = "." + targets[0] + "." + uuid.uuid4().hex
            open(os.path.join(directory, recent), "xb").close()
            self.spool.sweep()
            self.assertEqual(sorted(n for n in os.listdir(directory) if n.startswith(".")),
                             sorted(keep + [recent]))

    def test_vanished_temporary_does_not_stop_heartbeat(self):
        path = os.path.join(self.spool.state, ".sequence." + uuid.uuid4().hex)
        open(path, "xb").close()
        os.utime(path, (0, 0))
        unlink = os.unlink

        def vanish(name):
            unlink(name)
            unlink(name)

        with patch.object(os, "unlink", vanish):
            self.assertEqual(kl.periodic(self.cfg), kl.DONE)
        self.assertFalse(os.path.exists(path))

    def test_clock_jump_during_capture(self):
        sweeper = kl.Spool(self.cfg.state)
        locking = threading.Event()
        rename = os.rename
        sweeps = []

        def lock():
            locking.set()
            return self.spool.spool_lock()

        def during_write(src, dst):
            if dst.endswith(".linux.new"):
                sweeps.append(worker.submit(sweeper.sweep))
                self.assertTrue(locking.wait(2))
                self.assertFalse(sweeps[0].done())
            rename(src, dst)

        with ThreadPoolExecutor(1) as worker, patch.object(sweeper, "spool_lock", lock), \
                patch.object(os, "rename", during_write), \
                patch.object(time, "time", return_value=time.time() + 2 * kl.STALE_TEMP):
            name = self.spool.add("linux", b"captured")
            sweeps[0].result(timeout=2)
        self.assertEqual(self.spool.read(name), b"captured")


class Heartbeat(Base):
    def test_two_periodic_callers_while_hook_awaits_answer(self):
        waiting = {"linux": threading.Event(), "heartbeat": threading.Event()}
        release = threading.Event()

        def answer(endpoint, body):
            waiting[endpoint].set()
            release.wait(8)
            return stored(endpoint, body["id"])

        self.rx.answer = answer
        with ThreadPoolExecutor(3) as workers:
            try:
                hook = workers.submit(kl.hook, self.cfg, kl.zed_event(ZED_ENV))
                self.assertTrue(waiting["linux"].wait(2))
                first = workers.submit(kl.periodic, self.cfg)
                self.assertTrue(waiting["heartbeat"].wait(2))
                second = workers.submit(kl.periodic, self.cfg)
                self.assertIsNone(second.result(timeout=2))
                self.assertEqual([e for e, _, _ in self.rx.requests], ["linux", "heartbeat"])
            finally:
                release.set()
            hook.result()
            self.assertEqual(first.result(), kl.DONE)
        self.assertEqual(self.queued(), [])
        self.assertEqual(kl.periodic(self.cfg), kl.DONE)

    def test_bind_mount_and_remount_on_the_same_device(self):
        # Real directories on one device. Only the kernel mount IDs and
        # the capacity reading are stood in for.
        stats = os.statvfs_result((4096, 4096, 100, 5, 5, 0, 0, 0, 0, 0))

        def measure(fd):
            self.assertTrue(os.path.samestat(os.fstat(fd), os.stat(self.root)))
            return stats

        with patch.object(os, "fstatvfs", side_effect=measure) as read:
            with patch.object(kl, "_mount_id", side_effect=[12, 7, 12]):
                self.assertEqual(kl.measure(self.root), {"used": 95})
            with patch.object(kl, "_mount_id", side_effect=[12, 7, 13]):
                self.assertEqual(kl.measure(self.root),
                                 {"error": "mount changed while measured"})
            self.assertEqual(read.call_count, 2)

    def test_a_filesystem_without_a_size_is_an_error(self):
        stats = os.statvfs_result((4096, 4096, 0, 0, 0, 0, 0, 0, 0, 0))
        with patch.object(kl, "_mounted_stats", return_value=stats):
            self.assertEqual(kl.measure("/x"), {"error": "it reports no size"})

    def test_fresh_first_then_queue(self):
        old = kl.envelope(self.cfg, events=[{"source": "zed"}])
        self.spool.add("linux", kl.encode(old), tried=True)
        self.fake_zpool("tank\t123\tONLINE\t41\nbackup\t456\tDEGRADED\t85\n")
        self.assertEqual(kl.periodic(self.cfg), kl.DONE)
        endpoints = [e for e, _, _ in self.rx.requests]
        self.assertEqual(endpoints, ["heartbeat", "linux"])
        hb = self.rx.bodies("heartbeat")[0]
        self.assertEqual((hb["queue"], hb["rejected"]), (1, 0))
        self.assertNotIn("defender", hb)
        self.assertEqual(hb["pools"], [
            {"name": "tank", "guid": "123", "health": "ONLINE", "used": 41},
            {"name": "backup", "guid": "456", "health": "DEGRADED", "used": 85}])
        self.assertEqual(hb["version"], {"reporter": {"name": kl.NAME, "version": kl.VERSION}})

    def test_unacknowledged_heartbeat_is_queued_and_resent(self):
        self.rx.answer = lambda e, b: (200, b'{"ok":true,"id":"' + b["id"].encode() + b'"}')
        self.assertEqual(kl.periodic(self.cfg), kl.KEEP)
        self.assertEqual(len(self.queued()), 1)
        self.assertTrue(self.queued()[0].endswith(".heartbeat.tried"))
        first = self.rx.requests[0][1]
        self.rx.answer = lambda e, b: stored(e, b["id"])
        kl.periodic(self.cfg)
        self.assertEqual(self.rx.requests[2][1], first)
        self.assertEqual(self.queued(), [])

    def storage(self):
        body = kl.heartbeat_body(self.cfg, self.spool)
        return {k: body[k] for k in ("pools", "pools_error", "filesystems") if k in body}

    def test_zpool_failure_is_reported(self):
        self.fake_zpool("", code=1)
        self.assertEqual(self.storage(), {"pools_error": "zpool exited 1"})
        self.cfg.zpool = [os.path.join(self.root, "no-such-zpool")]
        self.cfg.pools_expected = True
        self.assertEqual(self.storage(),
                         {"pools_error": "zpool could not run: No such file or directory"})
        self.fake_zpool("")
        self.assertEqual(self.storage(), {"pools": []})

    def test_a_host_without_zfs_says_nothing_unless_the_config_expects_pools(self):
        self.cfg.zpool = [os.path.join(self.root, "no-such-zpool")]
        self.cfg.pools_expected = False
        with patch.object(kl, "ZFS_MODULE", os.path.join(self.root, "no-module")):
            self.assertEqual(self.storage(), {})
        with patch.object(kl, "ZFS_MODULE", self.root):
            self.assertIn("pools_error", self.storage())
        self.cfg.zpool = []
        self.assertEqual(self.storage(), {})

    def test_a_pool_that_cannot_be_opened_keeps_its_health(self):
        # What zpool list prints for one: "-" for all but name, guid, health.
        self.fake_zpool("tank\t123\tFAULTED\t-\nbackup\t456\tONLINE\t50\n")
        self.assertEqual(self.storage(), {"pools": [
            {"name": "tank", "guid": "123", "health": "FAULTED",
             "error": "zpool gives the capacity as '-'"},
            {"name": "backup", "guid": "456", "health": "ONLINE", "used": 50}]})

    def test_rows_read_go_out_beside_what_was_not(self):
        self.fake_zpool("a\t1\tONLINE\t50\nb\t2\tONLINE\t101\na\t4\tDEGRADED\t1\n"
                        "5\t5\tONLINE\t5\nshort\tline\nc\t-\t-\t-\n", code=1)
        got = self.storage()
        self.assertEqual([(p["name"], p["guid"], p.get("used")) for p in got["pools"]],
                         [("b", "2", None), ("a", "4", 1), ("5", "5", 5)])
        self.assertEqual(got["pools_error"], "lines of zpool list not understood: 2; "
                         "pools left out (a name or guid twice, or too many): 1; zpool exited 1")

    def test_pools_not_online_go_first_where_not_all_fit(self):
        rows = [f"p{i}\t{i}\tONLINE\t1\n" for i in range(100)] + ["bad\t100\tDEGRADED\t1\n"]
        self.fake_zpool("".join(rows))
        got = self.storage()
        self.assertEqual((len(got["pools"]), got["pools"][-1]["name"]), (100, "bad"))
        self.assertIn("too many): 1", got["pools_error"])
        with patch.object(kl, "RESOURCES_BYTES", 100):
            self.assertEqual([p["name"] for p in self.storage()["pools"]], ["bad"])

    def test_filesystems_only_when_mounted(self):
        not_mounted = os.path.join(self.root, "not-a-mount")
        os.makedirs(not_mounted)
        gone = os.path.join(self.root, "gone")
        self.cfg.filesystems = ["/", not_mounted, gone, "nul\0"]
        root, *rest = self.storage()["filesystems"]
        self.assertEqual(root["mount"], "/")
        self.assertTrue(0 <= root["used"] <= 100)
        self.assertEqual(rest, [
            {"mount": not_mounted, "error": "not mounted"},
            {"mount": gone, "error": "No such file or directory"},
            {"mount": "nul\0", "error": "embedded null byte"}])

    def test_a_failed_listing_is_read_once_more(self):
        marker = os.path.join(self.root, "second")
        script = os.path.join(self.root, "zpool.py")
        with open(script, "w") as f:
            f.write(f"import os, sys\nif not os.path.exists({marker!r}):\n"
                    f"    open({marker!r}, 'w').close()\n    sys.exit('busy')\n"
                    "print('tank\\t1\\tONLINE\\t9')\n")
        self.cfg.zpool = [sys.executable, script]
        self.assertEqual(self.storage(), {"pools": [
            {"name": "tank", "guid": "1", "health": "ONLINE", "used": 9}]})

    def test_a_reading_stuck_for_good_costs_no_heartbeat_and_no_second_process(self):
        # A process no kill ends is stood in for by one that is not killed.
        starts = os.path.join(self.root, "starts")
        script = os.path.join(self.root, "zpool.py")
        with open(script, "w") as f:
            f.write(f"import os, time\nwith open({starts!r}, 'a') as f:\n"
                    "    f.write(f'{os.getpid()}\\n')\ntime.sleep(60)\n")
        self.cfg.zpool = [sys.executable, script]
        self.cfg.filesystems = ["/"]
        # Room for a Python to start in, on a busy host too.
        with patch.object(kl, "READ_TIMEOUT", 3.0), patch.object(kl, "REAP_WAIT", 0.05), \
                patch.object(subprocess.Popen, "kill"):
            self.assertEqual(kl.periodic(self.cfg), kl.DONE)
            self.assertEqual(kl.periodic(self.cfg), kl.DONE)
        with open(starts) as f:
            pid, = f.read().split()
        os.kill(int(pid), 9)
        beats = self.rx.bodies("heartbeat")
        self.assertEqual([b["pools_error"] for b in beats],
                         ["zpool timed out after 3 seconds", "an earlier reading is still stuck"])
        for b in beats:
            self.assertNotIn("pools", b)
            self.assertIn("used", b["filesystems"][0])

    def test_a_reading_ends_itself_when_the_reporter_died(self):
        argv = [sys.executable, "-c", "import time; time.sleep(60)"]
        with patch.object(kl, "READ_TIMEOUT", -6.0), patch.object(kl, "REAP_WAIT", 2.0):
            process = kl._start(self.cfg, "t", argv, subprocess.DEVNULL, subprocess.DEVNULL)
        with self.assertRaisesRegex(kl.ReadError, "still stuck"):
            kl._start(self.cfg, "t", argv, subprocess.DEVNULL, subprocess.DEVNULL)
        self.assertEqual(process.wait(timeout=30), -signal.SIGALRM)

    def test_whole_rows_of_a_listing_that_hangs_are_kept(self):
        script = os.path.join(self.root, "zpool.py")
        with open(script, "w") as f:
            f.write("import time\nprint('tank\\t1\\tFAULTED\\t-\\nb\\t2\\tONLI', end='', "
                    "flush=True)\ntime.sleep(60)\n")
        self.cfg.zpool = [sys.executable, script]
        with patch.object(kl, "READ_TIMEOUT", 2.0):
            got = self.storage()
        self.assertEqual([(p["name"], p["health"]) for p in got["pools"]], [("tank", "FAULTED")])
        self.assertEqual(got["pools_error"], "zpool timed out after 2 seconds")
        # An output that may have been cut: its last line may lack a digit.
        self.fake_zpool("a\t1\tONLINE\t95\n" + "b" * 3000 + "\t2\tONLINE\t9")
        with patch.object(kl, "OUTPUT_MAX", 4096):
            got = self.storage()
        self.assertEqual(got["pools_error"], "zpool wrote too much")
        self.assertEqual(got["pools"], [{"name": "a", "guid": "1", "health": "ONLINE", "used": 95}])

    def test_readings_share_one_deadline_and_none_waits_on_anothers_output(self):
        flood = [sys.executable, "-c", "import sys; sys.stdout.write('x' * 500_000)"]
        hang = [sys.executable, "-c", "import time; time.sleep(60)"]
        wanted = {f"hang {i}": hang for i in range(10)} | {"flood": flood}
        wanted["noisy"] = [sys.executable, "-c", "import sys\nprint('row')\n"
                           "sys.stderr.write('x' * 600_000)"]
        # Goes on writing whatever the answer, as a loop in a shell would.
        wanted["endless"] = [sys.executable, "-c", "import os\nwhile True:\n"
                             "    try: os.write(1, b'x' * 1000)\n    except OSError: pass"]
        started = time.monotonic()
        with patch.object(kl, "READ_TIMEOUT", 3.0):
            got = kl._run(self.cfg, wanted)
        self.assertEqual(got.pop("endless"), ("wrote too much", ""))
        self.assertLess(time.monotonic() - started, 3.0 + kl.REAP_WAIT)
        self.assertEqual(got.pop("flood"), (None, "x" * 500_000))
        self.assertEqual(got.pop("noisy"), ("wrote too much", "row\n"))
        self.assertEqual(set(got.values()), {("timed out after 3 seconds", "")})

    def test_the_largest_heartbeat_fits(self):
        worst = "\x01" * 300
        entries = [{"mount": "m" * 1290, "error": kl.reason(kl.ReadError(worst))}] * 100
        self.assertLessEqual(sum(len(kl.encode({"mount": e["mount"]})) for e in entries),
                             kl.RESOURCES_BYTES)
        pools, _ = kl._select([{"name": f"{i}" + "p" * 2000, "guid": str(i), "health": "X",
                                "error": worst[:200]} for i in range(100)])
        body = kl.envelope(self.cfg, pools=pools, pools_error=worst[:200], filesystems=entries)
        self.assertLess(len(kl.encode(body)), kl.POST_MAX - 64 * 1024)


if __name__ == "__main__":
    result = unittest.main(exit=False, verbosity=1).result
    if result.wasSuccessful():
        print("linux reporter tests ok")
        sys.exit(0)
    sys.exit(1)
