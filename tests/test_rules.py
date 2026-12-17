"""Unit tests covering all 24 audit rules (GA001-GA024) and zero false positives."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from gitattr_gate.parser import parse_bytes
from gitattr_gate.rules import RULE_CATALOG, audit_files


class TestAuditRules(unittest.TestCase):
    def _codes(self, raw: bytes, rel_dir: str = "", ignore: list[str] | None = None) -> set[str]:
        pf = parse_bytes(raw, ".gitattributes" if not rel_dir else f"{rel_dir}/.gitattributes", rel_dir)
        return {f.code for f in audit_files([pf], ignore_codes=ignore)}

    def test_clean_idiomatic_file_has_zero_findings(self) -> None:
        clean = (
            b"# Clean idiomatic .gitattributes\n"
            b"* text=auto\n"
            b"*.sh text eol=lf\n"
            b"*.bat text eol=crlf\n"
            b"*.png binary\n"
            b"*.psd filter=lfs diff=lfs merge=lfs -text\n"
            b"docs/** linguist-documentation=true\n"
            b"dist/** linguist-generated=true\n"
            b"/tests export-ignore\n"
        )
        pf = parse_bytes(clean, ".gitattributes")
        findings = audit_files([pf])
        self.assertEqual(findings, [])

    def test_hygiene_rules_ga001_to_ga005(self) -> None:
        self.assertIn("GA001", self._codes(b"\xef\xbb\xbf* text=auto\n"))
        self.assertIn("GA002", self._codes(b"* text=auto\r\n"))
        self.assertIn("GA002", self._codes(b"* text=auto\r"))
        self.assertIn("GA003", self._codes(b"*.txt text \xff\n"))
        self.assertIn("GA004", self._codes(b"* text=auto"))
        self.assertIn("GA005", self._codes(b"* text=auto   \n"))

    def test_syntax_and_macro_rules_ga006_to_ga011(self) -> None:
        self.assertIn("GA006", self._codes(b"!*.png -text\n"))
        self.assertIn("GA007", self._codes(b"docs/ linguist-vendored\n"))
        self.assertIn("GA008", self._codes(b'"unclosed pattern text\n'))
        self.assertIn("GA009", self._codes(b"*.txt\n"))
        self.assertIn("GA010", self._codes(b"*.txt --bad-attr\n"))
        self.assertIn("GA011", self._codes(b"[attr]custom -text\n", rel_dir="sub"))
        # Top-level macro is allowed
        self.assertNotIn("GA011", self._codes(b"[attr]custom -text\n", rel_dir=""))

    def test_values_typos_and_conflicts_ga012_to_ga016(self) -> None:
        self.assertIn("GA012", self._codes(b"*.txt crlf\n"))
        self.assertIn("GA013", self._codes(b"*.sh text eol=LF\n"))
        self.assertIn("GA013", self._codes(b"*.sh text eol\n"))
        self.assertIn("GA014", self._codes(b"*.md text=true\n"))
        self.assertIn("GA014", self._codes(b"*.png binary=true\n"))
        # Valid text=auto and linguist-generated=true must NOT trigger GA014
        self.assertNotIn("GA014", self._codes(b"* text=auto\ndist/** linguist-generated=true\n"))
        self.assertIn("GA015", self._codes(b"docs/** linguist-vendor\n"))
        self.assertIn("GA015", self._codes(b"/tests export_ignore\n"))
        self.assertIn("GA016", self._codes(b"*.png binary text\n"))
        self.assertIn("GA016", self._codes(b"*.png -text eol=lf\n"))
        self.assertIn("GA016", self._codes(b"*.psd filter=lfs diff=lfs merge=lfs text\n"))

    def test_lfs_catchall_shadowing_and_duplicates_ga017_to_ga020(self) -> None:
        self.assertIn("GA017", self._codes(b"*.psd filter=lfs\n"))
        self.assertIn("GA017", self._codes(b"*.psd filter=lfs diff=lfs merge=lfs\n"))
        self.assertNotIn("GA017", self._codes(b"*.psd filter=lfs diff=lfs merge=lfs -text\n"))
        self.assertIn("GA018", self._codes(b"* text\n"))
        self.assertNotIn("GA018", self._codes(b"* text\n*.png binary\n"))
        self.assertIn("GA019", self._codes(b"*.png binary\n* text=auto\n"))
        self.assertNotIn("GA019", self._codes(b"* text=auto\n*.png binary\n"))
        self.assertIn("GA020", self._codes(b"*.py text eol=lf\n*.py text eol=crlf\n"))

    def test_security_rules_ga021_and_ga022(self) -> None:
        self.assertIn("GA021", self._codes("*.sh text \u202e eol=lf\n".encode("utf-8")))
        self.assertIn("GA022", self._codes(b"*.secret filter=evil_smudge\n"))
        self.assertIn("GA022", self._codes(b"*.custom diff=my_textconv\n"))
        self.assertIn("GA022", self._codes(b"*.custom merge=my_driver\n"))
        # Built-in diff/merge drivers must NOT trigger GA022
        self.assertNotIn("GA022", self._codes(b"*.py diff=python\n*.lock merge=union\n"))

    def test_repo_rules_ga023_and_ga024(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "img").mkdir()
            (root / "img" / "banner.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00")
            (root / ".husky").mkdir()
            (root / ".husky" / "pre-commit").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

            pf = parse_bytes(b"* text eol=crlf\n", ".gitattributes", "")
            findings = audit_files([pf], repo_root=root)
            codes = {f.code for f in findings}
            self.assertIn("GA023", codes)
            self.assertIn("GA024", codes)

            # With proper overrides, neither GA023 nor GA024 fires
            pf_safe = parse_bytes(
                b"* text=auto\n*.png binary\n.husky/* text eol=lf\n",
                ".gitattributes",
                "",
            )
            findings_safe = audit_files([pf_safe], repo_root=root)
            self.assertEqual(findings_safe, [])

    def test_ignore_codes_and_catalog_completeness(self) -> None:
        self.assertEqual(len(RULE_CATALOG), 24)
        codes = self._codes(b"* text=auto", ignore=["GA004"])
        self.assertNotIn("GA004", codes)


if __name__ == "__main__":
    unittest.main()
