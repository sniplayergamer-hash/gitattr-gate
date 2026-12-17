"""Adversarial security regression tests (Rounds 1, 2 & 3)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

from gitattr_gate.cli import discover_gitattributes
from gitattr_gate.fixer import fix_bytes, fix_file
from gitattr_gate.formatters import format_sarif
from gitattr_gate.matcher import match_path
from gitattr_gate.parser import parse_bytes, parse_file
from gitattr_gate.rules import Finding, audit_files


class TestSecurityRound1(unittest.TestCase):
    def test_symlink_gitattributes_is_skipped_in_repo_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            root.mkdir()
            outside = Path(tmp) / "outside_secret.txt"
            outside.write_text("* text=auto\n", encoding="utf-8")

            link = root / ".gitattributes"
            os.symlink(outside, link)

            found = discover_gitattributes([], repo_root=root)
            self.assertEqual(found, [])

    def test_fix_file_refuses_in_place_symlink_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "target.txt"
            target.write_bytes(b"*.sh text eol=LF\r\n")
            link = Path(tmp) / ".gitattributes"
            os.symlink(target, link)

            with self.assertRaises(ValueError):
                fix_file(link, in_place=True)
            self.assertEqual(target.read_bytes(), b"*.sh text eol=LF\r\n")

    def test_parse_file_enforces_max_bytes_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / ".gitattributes"
            big.write_bytes(b"* text=auto\n" * 200)
            with self.assertRaises(ValueError):
                parse_file(big, max_bytes=128)

    def test_malformed_regex_character_class_does_not_crash(self) -> None:
        self.assertFalse(match_path("[z-a].txt", "a.txt"))
        self.assertFalse(match_path("[a-\\].txt", "a.txt"))
        self.assertTrue(match_path("[z-a].txt", "[z-a].txt"))


class TestSecurityRound2(unittest.TestCase):
    def test_fixer_refuses_to_corrupt_invalid_utf8(self) -> None:
        latin1_bytes = b"# T\xfcrk\xe7e yorum\n*.sh text eol=LF\n"
        with self.assertRaises(ValueError):
            fix_bytes(latin1_bytes, ".gitattributes")

    def test_fix_file_preserves_original_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ga = Path(tmp) / ".gitattributes"
            ga.write_bytes(b"*.sh text eol=LF\r\n")
            os.chmod(ga, 0o644)

            fix_file(ga, in_place=True)
            mode = stat.S_IMODE(ga.stat().st_mode)
            self.assertEqual(mode, 0o644)

    def test_sarif_percent_encodes_spaces_and_unicode_uris(self) -> None:
        f = Finding(
            code="GA001",
            severity="error",
            file_path="my repo/çalışma #1/.gitattributes",
            line_no=1,
            message="BOM detected",
        )
        sarif = json.loads(format_sarif([f]))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn(" ", uri)
        self.assertNotIn("#", uri)
        self.assertIn("%20", uri)
        self.assertIn("%23", uri)

    def test_repo_ga023_detects_extensionless_binary_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Extensionless ELF-like binary with null bytes
            (root / "my_tool_bin").write_bytes(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00")
            pf = parse_bytes(b"* text\n", ".gitattributes", "")
            findings = audit_files([pf], repo_root=root)
            ga023 = [f for f in findings if f.code == "GA023"]
            self.assertEqual(len(ga023), 1)
            self.assertIn("my_tool_bin", ga023[0].message)
            self.assertIn("my_tool_bin binary", ga023[0].hint)


class TestSecurityRound3(unittest.TestCase):
    def test_unknown_ignore_code_emits_stderr_warning(self) -> None:
        import io
        from contextlib import redirect_stderr
        from gitattr_gate.cli import _parse_ignore_list

        buf = io.StringIO()
        with redirect_stderr(buf):
            codes = _parse_ignore_list("GA004,GA999")
        self.assertEqual(codes, ["GA004", "GA999"])
        self.assertIn("warning: unknown rule code(s)", buf.getvalue())
        self.assertIn("GA999", buf.getvalue())

    def test_no_dangerous_builtins_or_bare_except_in_source(self) -> None:
        import ast

        src_root = Path(__file__).resolve().parent.parent / "src"
        forbidden_names = {"eval", "exec", "__import__"}
        for py_file in sorted(src_root.rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, forbidden_names, f"{py_file}:{node.lineno}")
                if isinstance(node, ast.ExceptHandler):
                    self.assertIsNotNone(node.type, f"bare except in {py_file}:{node.lineno}")


if __name__ == "__main__":
    unittest.main()
