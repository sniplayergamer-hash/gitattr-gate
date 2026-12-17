"""Stress, malformed input, ReDoS, and Turkish/Unicode multilingual tests."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from gitattr_gate.fixer import fix_bytes
from gitattr_gate.formatters import format_github, format_json, format_sarif, format_text
from gitattr_gate.matcher import explain_path, match_path
from gitattr_gate.parser import parse_bytes
from gitattr_gate.rules import audit_files


class TestStressAndUnicode(unittest.TestCase):
    def test_empty_comments_only_and_binary_garbage(self) -> None:
        for payload in (
            b"",
            b"\n\n   \n# only comments\n# second comment\n",
            b"\x00\xff\xfe\x80\x81\x82\x83\x00",
            b'"unclosed\xff\xfe',
        ):
            pf = parse_bytes(payload, ".gitattributes")
            findings = audit_files([pf])
            # All formatters must succeed cleanly on arbitrary findings
            _ = format_text(findings)
            _ = json.loads(format_json(findings))
            _ = json.loads(format_sarif(findings))
            _ = format_github(findings)
            if pf.decode_error:
                with self.assertRaises(ValueError):
                    fix_bytes(payload, ".gitattributes")
            else:
                _ = fix_bytes(payload, ".gitattributes")

    def test_turkish_and_multilingual_unicode_paths(self) -> None:
        content = (
            "# Türkçe ve çok dilli yollar: çğıöşü ÇĞIÖŞÜ 日本語 🔥\n"
            "* text=auto\n"
            '"çalışma/ğüşiöç rapor.pdf" binary\n'
            "belgeler/şifre_*.txt text eol=lf\n"
            "日本語/*.png binary\n"
            "🔥/*.sh text eol=lf\n"
        ).encode("utf-8")

        pf = parse_bytes(content, ".gitattributes", "")
        self.assertEqual(audit_files([pf]), [])

        exp_tr = explain_path("çalışma/ğüşiöç rapor.pdf", [pf])
        self.assertEqual(exp_tr.effective["text"].kind, "unset")

        exp_jp = explain_path("日本語/画像.png", [pf])
        self.assertEqual(exp_jp.effective["text"].kind, "unset")

        exp_emoji = explain_path("🔥/başlat.sh", [pf])
        self.assertEqual(exp_emoji.effective["eol"].value, "lf")

        # Repo-aware Unicode file check (GA023/GA024 with Turkish filenames)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tr_dir = root / "görseller"
            tr_dir.mkdir()
            (tr_dir / "şablon.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00")
            (root / "dağıtım.sh").write_text("#!/bin/sh\necho merhaba\n", encoding="utf-8")

            pf_bad = parse_bytes(b"* text eol=crlf\n", ".gitattributes", "")
            findings = audit_files([pf_bad], repo_root=root)
            codes = {f.code for f in findings}
            self.assertIn("GA023", codes)
            self.assertIn("GA024", codes)

            # JSON preserves Turkish UTF-8 characters unescaped
            rendered_json = format_json(findings)
            self.assertIn("görseller/şablon.png", rendered_json)
            self.assertIn("dağıtım.sh", rendered_json)

    def test_large_2000_rule_file_performance(self) -> None:
        lines = ["* text=auto"]
        for i in range(2000):
            lines.append(f"pkg_{i}/assets/*.ext{i} binary")
        data = ("\n".join(lines) + "\n").encode("utf-8")

        t0 = time.perf_counter()
        pf = parse_bytes(data, ".gitattributes", "")
        findings = audit_files([pf])
        exp = explain_path("pkg_1999/assets/sample.ext1999", [pf])
        fix_res = fix_bytes(data, ".gitattributes")
        elapsed_ms = (time.perf_counter() - t0) * 1000

        self.assertEqual(findings, [])
        self.assertEqual(exp.effective["text"].kind, "unset")
        self.assertFalse(fix_res.changed)
        self.assertLess(elapsed_ms, 500.0, f"2000-rule pipeline too slow: {elapsed_ms:.1f}ms")

    def test_redos_pathological_globs_stay_fast(self) -> None:
        t0 = time.perf_counter()
        self.assertFalse(match_path("a/**/b/**/c/**/d/**/e.txt", "a/" + "x/" * 250 + "z.txt"))
        self.assertFalse(match_path("***a***b***c***d***e", "x" * 500 + "z"))
        elapsed_ms = (time.perf_counter() - t0) * 1000
        self.assertLess(elapsed_ms, 50.0, f"Glob matching too slow: {elapsed_ms:.1f}ms")


if __name__ == "__main__":
    unittest.main()
