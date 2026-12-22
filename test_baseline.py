"""Offline checks only. Use a fresh, private home for every generated fixture."""
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

BUNDLE = Path(__file__).resolve().parent / "bundle"


class BaselineTests(unittest.TestCase):
    def test_reject_incomplete_rules(self):
        validate = runpy.run_path(str(BUNDLE / "firewall.py"))["validate_baseline"]
        for invalid in (None, {}, [], {"unrelated": [{"path": "/tmp/*"}] * 66}):
            with self.assertRaises(ValueError):
                validate(invalid)

    def test_local_exit_reference(self):
        with tempfile.TemporaryDirectory() as home:
            env = {"HOME": home, "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}

            def pin(*args, value=""):
                command = ["/usr/bin/python3", "-IB", str(BUNDLE / "exitpin.py"), *args]
                return subprocess.run(command, text=True, input=value, env=env).returncode == 0

            self.assertFalse(pin("--ready"))
            self.assertTrue(pin("--new", value="TW 1.1.1.1"))
            self.assertTrue(pin("--ready"))
            self.assertTrue(pin(value="TW 1.1.1.1"))
            self.assertFalse(pin(value="TW 8.8.8.8"))
            self.assertFalse(pin("--new", value="TW 127.0.0.1"))
            reference = next(Path(home).rglob("exit-reference.json"))
            self.assertNotIn("1.1.1.1", reference.read_text())
            os.chmod(reference, 0o666)
            self.assertFalse(pin("--ready"))


if __name__ == "__main__":
    unittest.main()
