"""Unit tests for parser.py and matcher.py."""

from __future__ import annotations

import unittest

from gitattr_gate.matcher import explain_path, match_path
from gitattr_gate.parser import parse_attr_token, parse_bytes


class TestParser(unittest.TestCase):
    def test_empty_file(self) -> None:
        pf = parse_bytes(b"", ".gitattributes")
        self.assertFalse(pf.has_bom)
        self.assertFalse(pf.has_crlf)
        self.assertFalse(pf.has_bare_cr)
        self.assertFalse(pf.missing_final_newline)
        self.assertEqual(pf.rules, [])

    def test_bom_crlf_and_missing_newline(self) -> None:
        pf = parse_bytes(b"\xef\xbb\xbf* text=auto\r\n*.png binary", ".gitattributes")
        self.assertTrue(pf.has_bom)
        self.assertTrue(pf.has_crlf)
        self.assertTrue(pf.missing_final_newline)
        self.assertEqual(len(pf.rules), 2)
        self.assertEqual(pf.rules[0].pattern, "*")
        self.assertEqual(pf.rules[1].pattern, "*.png")

    def test_bare_cr_and_invalid_utf8(self) -> None:
        pf = parse_bytes(b"*.txt text\r*.bin binary\xff\n", ".gitattributes")
        self.assertTrue(pf.has_bare_cr)
        self.assertIsNotNone(pf.decode_error)
        self.assertEqual(len(pf.rules), 2)

    def test_quoted_and_escaped_patterns(self) -> None:
        data = (
            b'# Comment line\n'
            b'"path with spaces/file 1.txt" text eol=lf\n'
            b'escaped\\ space.md text\n'
            b'\\#literal-hash.txt text\n'
            b'"unclosed.txt text\n'
        )
        pf = parse_bytes(data, ".gitattributes")
        self.assertEqual(len(pf.rules), 4)
        self.assertEqual(pf.rules[0].pattern, "path with spaces/file 1.txt")
        self.assertTrue(pf.rules[0].is_quoted_pattern)
        self.assertFalse(pf.rules[0].has_unclosed_quote)
        self.assertEqual(pf.rules[1].pattern, "escaped space.md")
        self.assertEqual(pf.rules[2].pattern, "#literal-hash.txt")
        self.assertTrue(pf.rules[3].has_unclosed_quote)

    def test_attr_token_kinds(self) -> None:
        self.assertEqual(parse_attr_token("text").kind, "set")
        self.assertEqual(parse_attr_token("-text").kind, "unset")
        self.assertEqual(parse_attr_token("!text").kind, "unspecified")
        tok = parse_attr_token("eol=lf")
        self.assertEqual(tok.kind, "value")
        self.assertEqual(tok.name, "eol")
        self.assertEqual(tok.value, "lf")
        self.assertEqual(parse_attr_token("--bad").kind, "invalid")
        self.assertEqual(parse_attr_token("=val").kind, "invalid")
        self.assertEqual(parse_attr_token("").kind, "invalid")

    def test_macro_and_hidden_unicode(self) -> None:
        data = ("[attr]mybin -diff -merge -text\n# comment \u202e hidden\n*.dat\u200b binary\n").encode("utf-8")
        pf = parse_bytes(data, ".gitattributes")
        self.assertTrue(pf.rules[0].is_macro)
        self.assertEqual(pf.rules[0].macro_name, "mybin")
        self.assertEqual(len(pf.comment_hidden_unicode), 1)
        self.assertEqual(pf.comment_hidden_unicode[0][2], "U+202E")
        self.assertEqual(len(pf.rules[1].hidden_unicode), 1)
        self.assertEqual(pf.rules[1].hidden_unicode[0][1], "U+200B")


class TestMatcherAndExplain(unittest.TestCase):
    def test_glob_matching_semantics(self) -> None:
        # Basename matching at any depth
        self.assertTrue(match_path("*.png", "logo.png"))
        self.assertTrue(match_path("*.png", "a/b/c/logo.png"))
        self.assertFalse(match_path("*.png", "logo.jpg"))

        # Anchored leading slash
        self.assertTrue(match_path("/Makefile", "Makefile"))
        self.assertFalse(match_path("/Makefile", "sub/Makefile"))

        # Path containing slash is anchored to rule_rel_dir
        self.assertTrue(match_path("docs/*.md", "docs/guide.md"))
        self.assertFalse(match_path("docs/*.md", "a/docs/guide.md"))
        self.assertFalse(match_path("docs/*.md", "docs/sub/guide.md"))

        # Double star **
        self.assertTrue(match_path("docs/**", "docs/a/b/c.md"))
        self.assertTrue(match_path("**/test_*.py", "test_a.py"))
        self.assertTrue(match_path("**/test_*.py", "pkg/sub/test_a.py"))
        self.assertTrue(match_path("a/**/b.txt", "a/b.txt"))
        self.assertTrue(match_path("a/**/b.txt", "a/x/y/b.txt"))

        # Character classes and ?
        self.assertTrue(match_path("file?.txt", "file1.txt"))
        self.assertFalse(match_path("file?.txt", "file12.txt"))
        self.assertTrue(match_path("v[0-9].txt", "v5.txt"))
        self.assertFalse(match_path("v[!0-9].txt", "v5.txt"))

        # Trailing slash never matches files
        self.assertFalse(match_path("docs/", "docs/readme.md"))

    def test_nested_directory_precedence(self) -> None:
        root_pf = parse_bytes(b"* text=auto\n*.sh text eol=lf\n", ".gitattributes", "")
        sub_pf = parse_bytes(b"*.sh text eol=crlf\n", "win/.gitattributes", "win")

        exp_root = explain_path("scripts/run.sh", [root_pf, sub_pf])
        self.assertEqual(exp_root.effective["eol"].value, "lf")

        exp_win = explain_path("win/run.sh", [root_pf, sub_pf])
        self.assertEqual(exp_win.effective["eol"].value, "crlf")
        self.assertTrue(any(curr.file_path == "win/.gitattributes" for _, curr in exp_win.overrides))

    def test_builtin_and_custom_macros_with_cycle_guard(self) -> None:
        data = (
            b"[attr]custom_bin binary linguist-generated=true\n"
            b"[attr]loopA loopB\n"
            b"[attr]loopB loopA\n"
            b"*.asset custom_bin\n"
            b"*.rev -binary\n"
            b"*.unspec binary !binary\n"
            b"*.cyc loopA\n"
        )
        pf = parse_bytes(data, ".gitattributes", "")

        exp_asset = explain_path("x.asset", [pf])
        self.assertEqual(exp_asset.effective["text"].kind, "unset")
        self.assertEqual(exp_asset.effective["diff"].kind, "unset")
        self.assertEqual(exp_asset.effective["linguist-generated"].value, "true")

        exp_rev = explain_path("x.rev", [pf])
        self.assertEqual(exp_rev.effective["text"].kind, "set")

        exp_unspec = explain_path("x.unspec", [pf])
        self.assertNotIn("text", exp_unspec.effective)
        self.assertNotIn("binary", exp_unspec.effective)

        # Cycle macro terminates cleanly without RecursionError
        exp_cyc = explain_path("x.cyc", [pf])
        self.assertIn("loopA", exp_cyc.effective)


if __name__ == "__main__":
    unittest.main()
