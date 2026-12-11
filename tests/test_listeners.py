import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import selfsteal as app


class ListenerTests(unittest.TestCase):
    def test_no_listener_means_free_even_with_timewait_or_ipv6_only_listener(self):
        self.assertTrue(
            hasattr(app, "listeners"),
            "ACME must query listeners, not attempt a non-reuse bind",
        )
        for output, expected in [
            (b"", True),
            (b"LISTEN 0 128 [::1]:80 [::]:*\n", False),
        ]:
            with mock.patch.object(
                app, "run", return_value=subprocess.CompletedProcess([], 0, output, b"")
            ) as run:
                self.assertEqual(not app.listeners(80), expected)
                self.assertIn("-ltn", run.call_args.args)
                self.assertIn("sport = :80", run.call_args.args)

    def test_sample_extracts_only_named_global_counters(self):
        self.assertTrue(hasattr(app, "tcp_counters"), "read-only TCP diagnosis missing")
        text = "Tcp: InSegs RetransSegs EstabResets X\nTcp: 10 4 3 99\nTcpExt: TCPTimeouts TCPMTUPFail\nTcpExt: 2 1\n"
        self.assertEqual(
            app.tcp_counters(text),
            {
                "Tcp.RetransSegs": 4,
                "Tcp.EstabResets": 3,
                "TcpExt.TCPTimeouts": 2,
                "TcpExt.TCPMTUPFail": 1,
            },
        )
