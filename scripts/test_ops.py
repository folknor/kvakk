"""Run with python3 -B scripts/test_ops.py with tomlkit installed and kvakk on PATH."""

import contextlib
import importlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import check_doc_links
import edit_host
from store_posts import envelopes

HERE = Path(__file__).resolve().parent
CONFIG = f"""[tailnet]
listen = "100.64.0.1:8443"
[[machine]]
name = 'qa'
node = 'nOne'
[[agent]]
name = 'lab'
node = 'nTwo'
[[host]]
ipban = 'old'
staff = [
    'D\\user',
]
name = 'Qa' # keep this
token = '{"a"*64}'
[[host.known_process]]
parent_name = 'p'
user = 'u'
image = 'i'
command_line = "run"
[[host]]
name = 'nas'
token = '{"b"*64}'
[ntfy]
token = '{"c"*64}'
"""


class Operations(unittest.TestCase):
    def setUp(self):
        scratch = HERE.parent / ".test-scratch"
        scratch.mkdir(exist_ok=True)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory(dir=scratch)))
        self.path = self.root / "receiver.toml"
        self.path.write_text(CONFIG)

    def command(self, script, *args, code=0):
        result = subprocess.run(
            [sys.executable, "-B", HERE / (script + ".py"), self.path, *args],
            capture_output=True, text=True, umask=0o077,
        )
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertNotIn("a" * 64, result.stdout + result.stderr)
        return result.stdout

    def test_non_utf8_argument_is_a_usage_error(self):
        for args in [("open",), ("note",), ("note", "--to", "http://localhost:1", "--resend")]:
            result = subprocess.run(["kvakk", *args, b"\xff"], capture_output=True)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, b"")

    def test_host_only(self):
        self.path.chmod(0o640)
        self.command("rename-host", "lab", "new", code=1)
        self.command("rename-host", "nas", "QA", code=1)
        self.command("set-staff", "qa", "bare", code=1)
        self.assertEqual(self.path.read_text(), CONFIG)
        self.command("set-staff", "QA")
        self.command("set-site-rules", "ipban", "qa", "new")
        self.command("set-site-rules", "known-process", "qa", "p", "u", "i", "run")
        self.command("set-site-rules", "known-process", "qa", "p", "u", "i", "other")
        self.command("rename-host", "qa", "lab")
        expected = tomllib.loads(CONFIG)
        host = expected["host"][0]
        del host["staff"]
        host.update(name="lab", ipban="new")
        host["known_process"].append(dict(host["known_process"][0], command_line="other"))
        self.assertEqual(tomllib.loads(self.path.read_text()), expected)
        self.assertIn("# keep this", self.path.read_text())
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o640)
        self.command("rename-host", "qa", "new", code=1)

    def test_second_writer_waits_before_reading(self):
        locked = threading.Event()
        waiting = threading.Event()
        flock = edit_host.fcntl.flock

        def coordinate(fd, operation):
            if locked.is_set():
                waiting.set()
                flock(fd, operation)
            else:
                flock(fd, operation)
                locked.set()
                self.assertTrue(waiting.wait(5))

        with patch.object(edit_host.fcntl, "flock", coordinate), ThreadPoolExecutor(2) as pool:
            first = pool.submit(edit_host.edit, self.path, "qa", "staff", ["D\\staff"], "staff")
            self.assertTrue(locked.wait(5))
            second = pool.submit(edit_host.edit, self.path, "qa", "ipban", "new", "ipban")
            self.assertEqual((first.result(), second.result()), (0, 0))
        host = tomllib.loads(self.path.read_text())["host"][0]
        self.assertEqual(host["staff"], ["D\\staff"])
        self.assertEqual(host["ipban"], "new")

    def test_roster_refused_before_output(self):
        generator = importlib.import_module("make-config")
        with patch.object(generator, "__file__", str(self.root / "scripts" / "generator.py")):
            for names in (["ntfy"], ["Qa", "qa"], ["bad/name"]):
                with patch.object(generator, "HOSTS", [(name, {}) for name in names]):
                    with contextlib.redirect_stderr(io.StringIO()):
                        self.assertEqual(generator.main(), 1)
                self.assertFalse((self.root / ".secrets").exists())
                self.assertFalse((self.root / "config.toml").exists())

    def test_physical_positions_and_event_identity(self):
        prefix = b"\xc3\xa9"
        first = b'{"host":"h","sent":"s","events":[{"channel":"A","record":1,"id":10}]}'
        second = (
            b'{"host":"h","sent":"s","events":[{"channel":"C","id":30,"record":3},'
            b'{"id":20, "channel":"B", "record" : 2}]}'
        )
        start = prefix + first + b"\xff" + prefix
        data = start + second
        self.path.write_bytes(data)
        self.assertEqual([i for i, _ in envelopes(data)], [2, len(start)])
        self.assertTrue(self.command("store-posts", "2").startswith("2:"))
        self.assertEqual(self.command("show-event", "2"), "event 1: 'B' None id 20\n")

    def test_headings_and_file_coverage(self):
        links = check_doc_links
        doc = "guide" + ".md"
        (self.root / doc).write_text("## A  `heading`\n")
        names = ["hook", "test.sh", "test.service"]
        for name in names:
            (self.root / name).write_text(f'{doc} "A heading"\n')
        with patch.object(links, "ROOT", self.root), patch.object(links.subprocess, "run") as git:
            git.return_value.stdout = "\0".join(names)
            self.assertEqual(len(list(links.files())), len(names))
            self.assertEqual(links.main(), 0)


if __name__ == "__main__":
    if "--workspace-bin" in sys.argv:
        sys.argv.remove("--workspace-bin")
        directory = HERE.parent / (os.environ.get("CARGO_TARGET_DIR") or "target") / "debug"
        if not (directory / "kvakk").is_file():
            sys.exit(f"missing receiver in {directory}")
        os.environ["PATH"] = os.pathsep.join([str(directory), os.environ["PATH"]])
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("operations tests ok")
