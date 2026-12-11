import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import selfsteal as app

TEMPLATE = (Path(__file__).resolve().parents[1] / "selfsteal.conf").read_bytes()


class Http2Adoption(unittest.TestCase):
    def test_known_template_with_comments_and_pem_paths_but_not_foreign_site(self):
        self.assertTrue(
            hasattr(app, "manual_site"), "missing exact legacy template recognizer"
        )
        self.assertIsNotNone(app.manual_site(TEMPLATE))
        edited = TEMPLATE.replace(
            b"/etc/letsencrypt/live/sni.example.com/", b"/root/cert/lab.example.org/"
        ).replace(b"sni.example.com", b"lab.example.org")
        self.assertIsNotNone(app.manual_site(edited))
        for other in (
            edited.replace(
                b"    location = /", b"    include other-site.conf;\n    location = /"
            ),
            edited.replace(b"listen 127.0.0.1:", b"listen 0.0.0.0:"),
            edited + b"\nserver {}",
            b"server { return 404; }",
        ):
            self.assertIsNone(app.manual_site(other))

    def test_quoted_path_is_not_normalized(self):
        path = "/srv/cert  files/site.pem"
        cfg = TEMPLATE.replace(
            b"/etc/letsencrypt/live/sni.example.com/fullchain.pem;",
            b'"' + path.encode() + b'";',
        )
        self.assertEqual(app.manual_site(cfg)["certificate"], path)

    def test_modern_build_or_wrong_error_line_stops_without_any_writes(self):
        arg = app.parser().parse_args(
            [
                "install",
                "--domain",
                "lab.example.org",
                "--cert-dir",
                "/root/cert/lab.example.org",
                "--adopt",
            ]
        )
        reported = next(
            i
            for i, row in enumerate(TEMPLATE.splitlines(), 1)
            if row.strip() == b"http2 on;"
        )
        for version, line in [((1, 26, 0), reported), ((1, 24, 0), 1)]:
            with mock.patch.object(app, "put") as write, self.assertRaises(app.Error):
                app.repair_legacy_http2(
                    arg,
                    app.make_plan(arg),
                    (TEMPLATE, 0o644),
                    app.manual_site(TEMPLATE),
                    version,
                    app.LegacyHttp2(line),
                )
            write.assert_not_called()

    def test_wizard_requests_permission_not_silent_adoption(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site = root / "selfsteal.conf"
            site.write_bytes(TEMPLATE)
            (root / "privkey.pem").touch()
            with (
                mock.patch.object(app, "VHOST", site),
                mock.patch.object(app, "STATE", root),
                mock.patch("sys.stdin.isatty", return_value=True),
                mock.patch("shutil.which", return_value="binary"),
            ):
                for consent, expected in [("y", True), ("n", False)]:
                    with mock.patch(
                        "builtins.input",
                        side_effect=["lab.example.org", str(root) + "/", consent],
                    ) as ask:
                        if expected:
                            self.assertIn("--adopt", app.wizard())
                        else:
                            with self.assertRaisesRegex(app.Error, "Отменено"):
                                app.wizard()
                        self.assertEqual(ask.call_count, 3)

    def test_diagnostic_identifies_only_the_exact_file_no_config_or_secret_dump(self):
        text = b'unknown directive "http2" in ' + str(app.VHOST).encode() + b":6"

        def proc(err):
            return subprocess.CompletedProcess(
                ["nginx", "-t"],
                1,
                b"do-not-print-other-config",
                b"nginx: [emerg] " + err + b"\n",
            )

        with mock.patch.object(app, "run", return_value=proc(text)):
            with self.assertRaises(app.Error) as got:
                app.nginx_test()
            self.assertEqual(getattr(got.exception, "http2_line", None), 6)
            self.assertNotIn("do-not-print", str(got.exception))
        with mock.patch.object(
            app,
            "run",
            return_value=proc(text.replace(b"selfsteal.conf:", b"other.conf:")),
        ):
            with self.assertRaises(app.Error) as other:
                app.nginx_test()
            self.assertIsNone(getattr(other.exception, "http2_line", None))
