import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "selfsteal.py"


class CommandTests(unittest.TestCase):
    def cli(self, *args):
        self.assertTrue(CLI.is_file(), "standalone selfsteal installer is missing")
        return subprocess.run(
            [sys.executable, str(CLI), *args], capture_output=True, text=True
        )

    def test_plan_existing_cert_dir_no_root_or_files_needed(self):
        r = self.cli(
            "plan",
            "--domain",
            "vpn.example.org",
            "--cert-dir",
            "/root/cert/vpn.example.org",
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        plan = json.loads(r.stdout)
        self.assertEqual(
            plan["certificate"], "/root/cert/vpn.example.org/fullchain.pem"
        )
        self.assertEqual(plan["key_file"], "/root/cert/vpn.example.org/privkey.pem")
        self.assertEqual(
            plan["realitySettings"],
            {"target": "127.0.0.1:8443", "serverNames": ["vpn.example.org"], "xver": 0},
        )
        self.assertEqual(plan["sysctl"], {})
