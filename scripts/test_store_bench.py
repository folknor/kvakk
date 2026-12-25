"""Exercise the benchmark launcher with real wait4 results."""

import contextlib
import io
import json
import runpy
import signal
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BENCH = runpy.run_path(str(Path(__file__).with_name("store-bench.py")))
ROOT = BENCH["ROOT"]


class StoreBench(unittest.TestCase):
    def setUp(self):
        scratch = ROOT / ".test-scratch"
        scratch.mkdir(exist_ok=True)
        self.case = Path(self.enterContext(tempfile.TemporaryDirectory(dir=scratch)))
        (self.case / "data").mkdir()
        (self.case / "data/store").touch()

    def launch(self, script, deadline=5):
        child = self.case / "child"
        child.write_text(f"#!{sys.executable}\nimport signal, sys\n" + script)
        child.chmod(0o700)
        run = BENCH["run_once"]
        with patch.dict(run.__globals__, DEADLINE=deadline):
            return run(str(child), self.case, cold=False)

    def test_immediate_exit(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.launch("sys.exit('failed to start')")
        self.assertTrue(result["miss"])
        self.assertEqual(result["exit"], 1)
        self.assertGreater(result["peak_kib"], 0)
        self.assertEqual(err.getvalue(), "failed to start\n")

    def test_ready(self):
        result = self.launch(
            "signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))\n"
            "print('17 records replayed', file=sys.stderr)\n"
            "print('listening on loopback', file=sys.stderr)\n"
            "signal.pause()"
        )
        self.assertFalse(result["miss"])
        self.assertEqual(result["records"], 17)
        self.assertEqual(result["exit"], 0)

    def test_deadline(self):
        result = self.launch("signal.pause()", deadline=0.2)
        self.assertTrue(result["miss"])
        self.assertEqual(result["exit"], -signal.SIGTERM)

    def test_completed_case_still_goes_through_generator(self):
        (self.case / "progress").write_text(json.dumps({"done": True}))
        generate = BENCH["generate"]
        with patch.dict(generate.__globals__, STORES=self.case.parent), patch("subprocess.run") as run:
            run.return_value.returncode = 1
            self.assertEqual(generate([self.case.name, "2", "1", "1", "5", "1"]), 1)
            run.assert_called_once()


if __name__ == "__main__":
    if not unittest.main(exit=False).result.wasSuccessful():
        sys.exit(1)
    print("store benchmark tests ok")
