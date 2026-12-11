import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import selfsteal as app


class RecoveryTests(unittest.TestCase):
    def test_rollback_accepts_mixed_recorded_versions_after_interruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            site = p / "site.conf"
            hook = p / "hook"
            meta = p / "site.json"
            site.write_bytes(b"prior")
            updates = {site: (b"after", 0o644), hook: (b"new hook", 0o755)}
            with (
                mock.patch.object(app, "STATE", p),
                mock.patch.object(app, "VHOST", site),
                mock.patch.object(app, "HOOK", hook),
                mock.patch.object(app, "active", return_value=False),
                mock.patch.object(app, "restore_service"),
            ):
                app.put(
                    p / "previous.json", app.json_item(app.snapshot(updates, False))
                )
                app.put(site, updates[site])
                # Interruption after replacing the vhost but before creating the hook.
                app.rollback()
                self.assertEqual(site.read_bytes(), b"prior")
                self.assertFalse(hook.exists())
                self.assertFalse(meta.exists())

    def test_rollback_still_refuses_unknown_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            site = p / "site.conf"
            site.write_bytes(b"prior")
            updates = {site: (b"after", 0o644)}
            with (
                mock.patch.object(app, "STATE", p),
                mock.patch.object(app, "VHOST", site),
                mock.patch.object(app, "active", return_value=False),
            ):
                app.put(
                    p / "previous.json", app.json_item(app.snapshot(updates, False))
                )
                site.write_bytes(b"manual change")
                with self.assertRaises(app.Error):
                    app.rollback()
                self.assertEqual(site.read_bytes(), b"manual change")
                self.assertTrue((p / "previous.json").is_file())
