import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import selfsteal as app


class AutomationTests(unittest.TestCase):
    def test_acme_args_separate_lineage_and_never_bind_443(self):
        self.assertTrue(hasattr(app, "acme_args"), "ACME workflow missing")
        a = app.parser().parse_args(
            ["install", "--domain", "lab.example.org", "--issue", "--agree-tos"]
        )
        cmd = app.acme_args(a, None)
        self.assertIn("--standalone", cmd)
        self.assertNotIn("--nginx", cmd)
        self.assertNotIn("--force-renewal", cmd)
        self.assertEqual(
            cmd[cmd.index("--cert-name") + 1], "selfstealsni-lab.example.org"
        )
        cmd = app.acme_args(a, "/var/www/html")
        self.assertIn("--webroot", cmd)
        self.assertNotIn("--standalone", cmd)
        a.agree_tos = False
        with self.assertRaises(app.Error):
            app.acme_args(a, None)

    def test_reversible_network_and_partial_failure(self):
        self.assertTrue(hasattr(app, "net_change"), "network transaction missing")
        with (
            TemporaryDirectory() as td,
            mock.patch.object(app, "STATE", Path(td)),
            mock.patch.object(app, "SYSFILE", Path(td) / "net.conf"),
        ):
            start = {
                "net.ipv4.tcp_keepalive_time": 7200,
                "net.ipv4.tcp_keepalive_intvl": 75,
                "net.ipv4.tcp_keepalive_probes": 9,
                "net.ipv4.tcp_mtu_probing": 0,
            }
            current = start.copy()
            wanted = dict(zip(start, (75, 20, 6, 1)))
            with (
                mock.patch.object(app, "get_sys", side_effect=lambda k: current[k]),
                mock.patch.object(
                    app, "set_sys", side_effect=lambda k, v: current.update({k: v})
                ),
            ):
                app.net_change(wanted, True)
                self.assertEqual(current, wanted)
                self.assertTrue(app.SYSFILE.exists())
                app.net_change(wanted, True)
                current["net.ipv4.tcp_keepalive_time"] = 900
                with self.assertRaises(app.Error):
                    app.net_restore()
                self.assertEqual(current["net.ipv4.tcp_keepalive_time"], 900)
                current.update(wanted)
                app.net_restore()
                self.assertEqual(current, start)
                self.assertFalse(app.SYSFILE.exists())

            def flaky(k, v):
                if k == "net.ipv4.tcp_keepalive_probes" and v == 6:
                    raise app.Error("denied")
                current[k] = v

            with (
                mock.patch.object(app, "get_sys", side_effect=lambda k: current[k]),
                mock.patch.object(app, "set_sys", side_effect=flaky),
            ):
                with self.assertRaisesRegex(app.Error, "denied"):
                    app.net_change(wanted, True)
                self.assertEqual(current, start)
                self.assertFalse(app.SYSFILE.exists())
