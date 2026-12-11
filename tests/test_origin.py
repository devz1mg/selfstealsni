from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
import sys

sys.path.insert(0, str(ROOT))
import selfsteal as app


def args(*extra):
    return app.parser().parse_args(
        [
            "install",
            "--domain",
            "vpn.example.org",
            "--cert",
            "/root/cert/vpn.example.org/fullchain.pem",
            *extra,
        ]
    )


class OriginTests(unittest.TestCase):
    def test_renderer_binds_only_loopback_and_handles_old_nginx(self):
        self.assertTrue(hasattr(app, "render"), "nginx renderer missing")
        p = app.make_plan(args("--key", "/srv/test cert/site.key"))
        modern = app.render(p, (1, 26, 0))
        old = app.render(p, (1, 24, 0))
        self.assertEqual(
            [s.strip() for s in modern.splitlines() if "listen " in s],
            ["listen 127.0.0.1:8443 ssl;"],
        )
        self.assertIn("http2 on;", modern)
        self.assertNotIn("http2 on;", old)
        self.assertIn("127.0.0.1:8443 ssl http2;", old)
        self.assertIn('"/srv/test cert/site.key"', modern)
        self.assertNotIn("proxy_protocol", modern)

    def test_reject_injection_paths_and_unsafe_ports(self):
        for val in [
            "/tmp/x;return 200",
            "/tmp/$key",
            "/tmp/../a",
            "/tmp/\nkey",
            "relative",
            '/tmp/"key',
        ]:
            with self.subTest(val=val), self.assertRaises(app.Error):
                app.make_plan(args("--key", val))
        for val in [
            "https://a.test",
            "a.test:443",
            "a.test\nfoo",
            "127.0.0.1",
            "-a.test",
            "*.test",
        ]:
            with self.subTest(val=val), self.assertRaises(app.Error):
                app.fqdn(val)
        for val in ["443", "80", "65536", "-1"]:
            with self.subTest(val=val), self.assertRaises(app.Error):
                app.make_plan(args("--port", val))

    def test_site_transaction_restores_exact_prior_files_after_probe_failure(self):
        self.assertTrue(
            hasattr(app, "change_files"),
            "transaction with health-gated rollback missing",
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            a = root / "site"
            b = root / "hook"
            a.write_bytes(b"old")
            seen = []

            def fail():
                self.assertEqual(a.read_bytes(), b"new")
                self.assertEqual(b.read_bytes(), b"hook")
                raise app.Error("probe")

            with self.assertRaisesRegex(app.Error, "probe"):
                app.change_files(
                    {a: (b"new", 0o644), b: (b"hook", 0o755)},
                    fail,
                    lambda: seen.append(a.read_bytes()),
                )
            self.assertEqual(seen, [b"old"])
            self.assertFalse(b.exists())
