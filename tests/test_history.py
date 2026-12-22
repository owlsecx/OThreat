import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from othreat import history


class HistoryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "history.json"
        self.url = "https://example.org:9443/sensitive%20page?q=sensitive#private"
        for replace in (patch.object(history, "HISTORY_FILE", str(self.path)),
                        patch.object(Path, "home", return_value=self.root),
                        patch.object(history, "clear"), patch.object(history, "banner")):
            replace.start()
            self.addCleanup(replace.stop)
        mock = patch("othreat.interactive._do_full_check")
        self.check = mock.start()
        self.addCleanup(mock.stop)

    def select(self):
        with patch("builtins.input", return_value="1"), redirect_stdout(io.StringIO()) as out:
            history.module_history()
        self.assertNotIn("sensitive", out.getvalue())

    def test_roundtrip_and_provider_selection(self):
        for vt, us in ((True, False), (False, True), (True, True)):
            history.append_history({"url": self.url}, do_vt=vt, do_us=us)
            self.assertNotIn("sensitive", self.path.read_text())
            self.assertEqual(self.path.stat().st_mode & 0o077, 0)
            self.select()
            self.check.assert_called_once_with(self.url, do_vt=vt, do_us=us)
            self.check.reset_mock()

    def test_missing_key(self):
        history.append_history({"url": self.url})
        key = next(self.root.rglob("*.key"))
        self.assertEqual(key.stat().st_mode & 0o077, 0)
        key.unlink()
        old = self.path.read_bytes()
        self.select()
        self.check.assert_not_called()
        with patch.object(history, "warn"):
            history.append_history({"url": self.url})
        self.assertEqual(self.path.read_bytes(), old)
        self.assertFalse(key.exists())

    def test_modified_record(self):
        history.append_history({"url": self.url})
        row = history.load_history()[0]
        for field in ("url", "rescan_v1"):
            self.path.write_text(json.dumps([{**row, field: "https://different.invalid"}]))
            self.select()
            self.check.assert_not_called()

    def test_old_origin_requires_input(self):
        self.path.write_text(json.dumps([{"url": "https://example.org:9443"}]))
        with patch("getpass.getpass", side_effect=["", "https://other.invalid", self.url]):
            self.select()
            self.select()
            self.check.assert_not_called()
            self.select()
            self.check.assert_called_once_with(self.url, do_vt=True, do_us=True)

    def test_unreadable_history(self):
        self.path.write_text("incomplete")
        with patch.object(history, "warn"):
            history.append_history({"url": self.url})
        self.assertEqual(self.path.read_text(), "incomplete")
