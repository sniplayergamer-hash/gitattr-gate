"""Unit tests for deterministic auto-fixer (fixer.py)."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gitattr_gate.fixer import fix_bytes, fix_file


class TestFixer(unittest.TestCase):
    def test_deterministic_mechanical_fixes_and_idempotency(self) -> None:
        broken = (
            b"\xef\xbb\xbf"
            b"# Header comment preserved\r\n"
            b"\r\n"
            b"*.sh text eol=LF   \r\n"
            b"*.bat text eol=CRLF\r\n"
            b"*.txt crlf export_ignore\r\n"
            b"*.bin -crlf\r\n"
            b"docs/** linguist-vendor\r\n"
            b"*.psd filter=lfs"
        )
        res = fix_bytes(broken, ".gitattributes")
        self.assertTrue(res.changed)
        self.assertFalse(res.fixed_bytes.startswith(b"\xef\xbb\xbf"))
        self.assertNotIn(b"\r", res.fixed_bytes)
        self.assertTrue(res.fixed_bytes.endswith(b"\n"))

        expected = (
            "# Header comment preserved\n"
            "\n"
            "*.sh text eol=lf\n"
            "*.bat text eol=crlf\n"
            "*.txt text export-ignore\n"
            "*.bin -text\n"
            "docs/** linguist-vendored\n"
            "*.psd filter=lfs diff=lfs merge=lfs -text\n"
        )
        self.assertEqual(res.fixed_text, expected)
        self.assertIn("--- a/.gitattributes", res.diff)
        self.assertIn("+++ b/.gitattributes", res.diff)

        # Second pass must be a strict no-op (idempotent)
        res2 = fix_bytes(res.fixed_bytes, ".gitattributes")
        self.assertFalse(res2.changed)
        self.assertEqual(res2.actions, [])
        self.assertEqual(res2.diff, "")

    def test_does_not_guess_conflicting_lfs_with_text(self) -> None:
        data = b"*.psd filter=lfs text\n"
        res = fix_bytes(data, ".gitattributes")
        self.assertFalse(res.changed)

    def test_atomic_in_place_fix_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ga = Path(tmp) / ".gitattributes"
            ga.write_bytes(b"*.sh text eol=LF\r\n")

            # Dry run leaves file untouched
            res_dry = fix_file(ga, in_place=False)
            self.assertTrue(res_dry.changed)
            self.assertEqual(ga.read_bytes(), b"*.sh text eol=LF\r\n")

            # In-place writes atomically
            res_write = fix_file(ga, in_place=True)
            self.assertTrue(res_write.changed)
            self.assertEqual(ga.read_bytes(), b"*.sh text eol=lf\n")


if __name__ == "__main__":
    unittest.main()
