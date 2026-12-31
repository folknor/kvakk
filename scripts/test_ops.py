"""Run with python3 -B scripts/test_ops.py with kvakk on PATH."""

import contextlib
import importlib
import io
import os
import struct
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import check_doc_links
import edit_host
from host_config import toml_string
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


def watches(*hosts):
    """A store of one watch record each, of servers with their nodes."""
    def text(value):
        return struct.pack("<I", len(value)) + value

    store = b""
    for seq, watched in enumerate(hosts, 1):
        # Format 11, sequence, arrival, the tag of a watch with nodes.
        payload = struct.pack("<BQqBI", 11, seq, 1, 20, len(watched))
        for key, node in watched:
            # A server, its node, and no Defender expected.
            payload += text(key.encode()) + b"\x01\x01" + text(node) + b"\x01"
        payload += bytes(16)
        length = struct.pack("<I", len(payload))
        store += length + struct.pack("<II", zlib.crc32(length), zlib.crc32(payload)) + payload
    return store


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

    def test_case_only_rename(self):
        self.command("rename-host", "qa", "QA")
        self.assertEqual(tomllib.loads(self.path.read_text())["host"][0]["name"], "QA")

    def test_same_command_with_different_process_fields(self):
        for parent, user, image in [("P", "u", "i"), ("other", "u", "i"), ("p", "U", "i"), ("p", "u", "I")]:
            self.command("set-site-rules", "known-process", "qa", parent, user, image, "run")
        rules = tomllib.loads(self.path.read_text())["host"][0]["known_process"]
        self.assertEqual(len(rules), 4)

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

    def test_toml_strings(self):
        for value in ["", "plain", "D\\u", 'say "x"', "it's", "'\\\"", "a\tb\r\n\0\x1f\x7f", "\u2028\x85", "\U0001f986"]:
            self.assertEqual(tomllib.loads(f"x = {toml_string(value)}"), {"x": value})
        self.assertEqual(toml_string("C:\\a b"), "'C:\\a b'")

    def test_only_the_edited_statement_changes(self):
        head = """note = '''
[[host]]
name = "qa"
'''
[[ "host" ]] # = first
'staff' = [ "a", # one ]
  'b#', # = [[host]]
] # after "it" = ]
"na\\u006de"='Qa' # "name" = '#'
token = "t"
"""
        tail = """
# the box = nas
[[host]]
name = "nas"
token = "u"
[ntfy]
token = "n"
[[host.known_logon]]
account = "x\u2028" """
        source = head + tail
        old_list = head[head.index("[ \"a\""):head.index("] # after") + 1]
        edits = [
            ("qa", "name", "box", "='Qa' #", '="box" #'),
            ("qa", "staff", ["D\\u", "v"], old_list, "['D\\u', \"v\"]"),
            ("qa", "staff", [], f"'staff' = {old_list} # after \"it\" = ]\n", ""),
            ("qa", "ipban", "C:\\i.exe", 'token = "t"', "ipban = 'C:\\i.exe'\ntoken = \"t\""),
            ("nas", "staff", ["v"], 'name = "nas"\n', 'name = "nas"\nstaff = ["v"]\n'),
        ]
        for name, field, value, old, new in edits:
            with self.subTest(name=name, field=field, value=value):
                self.assertEqual(source.count(old), 1)
                result = edit_host.render(source, name, field, value)
                self.assertEqual(result, source.replace(old, new))
                crlf = edit_host.render(source.replace("\n", "\r\n"), name, field, value)
                self.assertEqual(crlf, result.replace("\n", "\r\n"))
        self.assertEqual(edit_host.render(source, "qa", "staff", ["a", "b#"]), source)
        self.assertEqual(edit_host.render(source, "nas", "staff", []), source)
        empty = '[[host]]\nname = "qa"\nstaff = [] # old\n'
        self.assertEqual(edit_host.render(empty, "qa", "staff", []), '[[host]]\nname = "qa"\n')
        # The last host's tables may stand behind others and end the file.
        rule = {"command_line": '"x" y'}
        added = "\n\n[[host.known_process]]\ncommand_line = '\"x\" y'\n"
        self.assertEqual(edit_host.render(source, "nas", "known_process", rule), source + added)

    def test_new_table_keeps_what_comments_disable(self):
        rule = {"parent_name": "p", "user": "u", "image": "i", "command_line": "c"}
        table = "\n[[host.known_process]]\n" + "".join(f'{k} = "{v}"\n' for k, v in rule.items())
        host = '[[host]]\nname = "qa"\n'
        live = '[[host]]\nname = "nas"\n'
        for before, after in [
            # Keys commented out stay the host's, with or without blank lines.
            ("# tamper = false\n", live),
            ("\n# staff = [\n\n#   'a',\n# ]\n", live),
            ("# tamper = false\n\n# the box\n", live),
            # A table commented out keeps its own keys, and is no owner of the new one.
            ("", '\n# [[host]]\n# name = "nas"\n'),
            ("# tamper = false\n", "# [[host.known_logon]] # one\n# account = 'a'\n\n" + live),
            # A heading stays with its table, where no key can be in the comments.
            ("# of qa\n", "\n# the box\n# in the cellar\n" + live),
            ("\n# Retired in December\n", ""),
            ("", live),
        ]:
            with self.subTest(before=before, after=after):
                result = edit_host.render(host + before + after, "qa", "known_process", rule)
                self.assertEqual(result, host + before + table + after)
        # The host commented out behind the live one comes back as itself.
        result = edit_host.render(host + '\n# [[host]]\n# name = "nas"\n', "qa", "known_process", rule)
        hosts = tomllib.loads(result.replace("# ", ""))["host"]
        self.assertEqual(hosts, [{"name": "qa", "known_process": [rule]}, {"name": "nas"}])

    def test_documented_config_can_be_edited(self):
        readme = (HERE.parent / "README.md").read_text()
        source = readme[readme.index("[[host]]\n"):]
        source = source[:source.index("```")]
        rule = {"parent_name": "p", "user": "D\\u", "image": "i", "command_line": '"c" d'}
        for index, host in enumerate(tomllib.loads(source)["host"]):
            for field, value in [("name", "new"), ("staff", ["D\\u"]), ("ipban", "i"), ("known_process", rule)]:
                expected = tomllib.loads(source)
                expected["host"][index][field] = [value] if field == "known_process" else value
                result = edit_host.render(source, host["name"], field, value)
                self.assertEqual(tomllib.loads(result), expected)
                for line in source.split("\n"):
                    if line.startswith("#"):
                        self.assertIn(line + "\n", result)
        result = edit_host.render(source, "server-01", "known_process", rule)
        added = result.index("\n[[host.known_process]]")
        self.assertLess(result.index("# ipban = "), added)
        self.assertLess(added, result.index("# [[host.known_process]]"))

    def test_other_spellings_are_refused(self):
        token = f"token = '{'a' * 64}'"
        ntfy = f"[ntfy]\ntoken = '{'c' * 64}'\n"
        inline = f"host = [\n  {{name = 'qa', {token}}},\n]\n{ntfy}"
        self.path.write_text(inline)
        self.command("rename-host", "qa", "new", code=1)
        self.command("set-staff", "qa", "D\\u", code=1)
        self.assertEqual(self.path.read_text(), inline)
        for rules in ("", "{parent_name='p', user='u', image='i', command_line='run'}"):
            source = f"[[host]]\nname = 'qa'\n{token}\nknown_process = [{rules}]\n{ntfy}"
            self.path.write_text(source)
            self.command("set-site-rules", "known-process", "qa", "p", "u", "i", "other", code=1)
            self.assertEqual(self.path.read_text(), source)
        done = self.command("set-site-rules", "known-process", "qa", "p", "u", "i", "run")
        self.assertIn("already present", done)
        self.command("set-staff", "qa", "D\\u")
        self.path.write_text(source + "bad = '" + "a" * 64)
        self.command("set-staff", "qa", code=1)

    def test_pinned_rename_warns_of_replacement(self):
        data = self.root / "data"
        data.mkdir()
        (data / "store").write_bytes(watches([("nas", b"nNas"), ("box", b"nBox")]))
        self.path.write_text(CONFIG.replace("name = 'nas'", "name = 'nas'\nnode = 'nNas'"))
        report = self.command("rename-host", "nas", "Box")
        self.assertIn("warning: host Box: node nNas replaces node nBox", report)
        self.assertIn("starts afresh", report)
        self.assertLess(report.index("warning:"), report.index("renamed nas to Box"))
        self.assertEqual(tomllib.loads(self.path.read_text())["host"][1]["name"], "Box")

    def test_rename_asks_the_store(self):
        def rename(new, code=0):
            result = subprocess.run(
                [sys.executable, "-B", HERE / "rename-host.py", self.path, "nas", new],
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, code, result.stderr)
            for token in "abc":
                self.assertNotIn(token * 64, result.stdout + result.stderr)
            return result

        self.assertIn("not checked", rename("nas1").stderr)
        self.path.write_text(CONFIG)
        # A link to nowhere is no missing directory.
        data = self.root / "data"
        data.symlink_to(self.root / "nowhere")
        self.assertIn("data", rename("nas1", 1).stderr)
        data.unlink()
        data.mkdir()
        self.assertIn("no store", rename("nas1").stdout)
        self.path.write_text(CONFIG)
        store = watches(
            [("box", b"nBox"), ("lap", b"nLap")],
            [("tower", b"nBox")],
        )
        (data / "store").write_bytes(store)
        # Its name now, an earlier one, and a forgotten node's.
        for name, node in [("tower", "nBox"), ("Box", "nBox"), ("lap", "nLap")]:
            refused = rename(name, 1)
            self.assertIn(f"host {name}: its name belongs to tailnet node {node}", refused.stderr)
            self.assertEqual(refused.stdout, "")
            self.assertEqual(self.path.read_text(), CONFIG)
        # Only a name is asked about: a store that cannot be read stops the
        # rename and no other edit.
        (data / "store").write_bytes(store[:20] + b"x" + store[21:])
        rename("nas1", 1)
        self.assertEqual(self.path.read_text(), CONFIG)
        self.command("set-staff", "nas", "D\\user")
        (data / "store").write_bytes(store)
        done = rename("nas1")
        self.assertIn("read up to record 2", done.stdout)
        self.assertEqual(done.stderr, "")
        self.assertEqual(tomllib.loads(self.path.read_text())["host"][1]["name"], "nas1")
        self.assertEqual((data / "store").read_bytes(), store)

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
        target = HERE.parent / (os.environ.get("CARGO_TARGET_DIR") or "target")
        directory = Path(os.environ.get("BROKKR_TEST_BIN_DIR") or
                         target / ".brokkr-build" / "target" / "debug")
        if not (directory / "kvakk").is_file():
            sys.exit(f"missing receiver in {directory}")
        os.environ["PATH"] = os.pathsep.join([str(directory), os.environ["PATH"]])
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("operations tests ok")
