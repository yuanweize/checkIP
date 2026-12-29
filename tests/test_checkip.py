import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from checkip import checkip, load_cities, parse_line, source_ip

ROOT = Path(__file__).resolve().parents[1]
LOG = """2026/12/29 09:00:00 tcp:192.0.2.10:12345 accepted tcp:service.example:443 email:alice@example.test
2026/12/29 09:01:00 198.51.100.20:55555 accepted tcp:service.example:443 email:alice2@example.test
2026/12/29 09:02:00 udp:[2001:db8::5]:443 accepted udp:example.test:53 email:alice@example.test
2026/12/29 09:03:00 tcp:192.0.2.10:12345 accepted tcp:alice.example:443 email:bob@example.test
2026/12/29 09:04:00 tcp:192.0.2.10:12345 accepted tcp:service.example:443 email:../escape@example.test
malformed
2026/12/29 09:05:00 not-an-ip accepted tcp:service.example:443 email:alice@example.test
"""


class Reports(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name)
        self.log = self.path / "access.log"
        self.log.write_text(LOG, encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_uid_and_safe_outputs(self):
        output = self.path / "reports"
        written = checkip("alice", self.log, output)
        self.assertEqual([x.name for x in written], ["alice.txt"])
        report = written[0].read_text()
        self.assertEqual(len(report.splitlines()), 2)
        self.assertIn("192.0.2.10", report)
        self.assertIn("2001:db8::5", report)
        self.assertNotIn("198.51.100.20", report)
        self.assertNotIn("alice.example", report)
        with self.assertRaises(ValueError):
            checkip("../escape", self.log, output)
        self.assertFalse((self.path / "escape.txt").exists())

    def test_all_users_and_malformed_rows(self):
        written = checkip("", self.log, self.path / "all")
        self.assertEqual([p.name for p in written], ["alice.txt", "alice2.txt", "bob.txt"])

    def test_addresses(self):
        self.assertEqual(source_ip("tcp:192.0.2.10:123"), "192.0.2.10")
        self.assertEqual(source_ip("udp:[2001:db8::5]:443"), "2001:db8::5")
        self.assertIsNone(parse_line("bad line"))
        with self.assertRaises(ValueError):
            source_ip("192.0.2.10:invalid")

    def test_cli_with_optional_city_map(self):
        city_file = self.path / "cities.json"
        city_file.write_text(json.dumps({"192.0.2.10": "Example City"}))
        output = self.path / "cli"
        run = subprocess.run([sys.executable, str(ROOT / "checkip.py"), "--log", str(self.log),
                              "--uid", "alice", "--output-dir", str(output),
                              "--city-map", str(city_file)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        report = (output / "alice.txt").read_text()
        self.assertIn("City:Example City", report)
        self.assertIn("City:unknown", report)

    def test_no_overwrites_or_symlink_following(self):
        output = self.path / "reports"
        output.mkdir()
        target = self.path / "keep.txt"
        target.write_text("KEEP")
        (output / "alice.txt").symlink_to(target)
        with self.assertRaises(FileExistsError):
            checkip("alice", self.log, output)
        self.assertEqual(target.read_text(), "KEEP")

    @unittest.skipUnless(os.name == "posix", "POSIX mode check")
    def test_private_modes(self):
        output = self.path / "private"
        written = checkip("alice", self.log, output)
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(written[0].stat().st_mode), 0o600)

    def test_bad_city_data(self):
        city_file = self.path / "cities.json"
        city_file.write_text("[]")
        with self.assertRaises(ValueError):
            load_cities(city_file)


if __name__ == "__main__":
    unittest.main()
