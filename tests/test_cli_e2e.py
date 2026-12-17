"""End-to-end subprocess CLI tests and action.yml compliance checks."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT / "src")
    return subprocess.run(
        [sys.executable, "-m", "gitattr_gate", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )


class TestCliEndToEnd(unittest.TestCase):
    def test_version_and_no_args_help(self) -> None:
        p_ver = _run_cli("--version")
        self.assertEqual(p_ver.returncode, 0)
        self.assertIn("gitattr-gate 0.1.0", p_ver.stdout)

        p_help = _run_cli()
        self.assertEqual(p_help.returncode, 0)
        self.assertIn("audit", p_help.stdout)
        self.assertIn("explain", p_help.stdout)
        self.assertIn("fix", p_help.stdout)

    def test_audit_exit_codes_and_strict_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            clean = root / ".gitattributes"
            clean.write_bytes(b"* text=auto\n*.png binary\n")
            p_ok = _run_cli("audit", str(clean))
            self.assertEqual(p_ok.returncode, 0)
            self.assertIn("OK (0 findings", p_ok.stdout)

            warn_only = root / "warn.gitattributes"
            warn_only.write_bytes(b"*.txt crlf\n")
            p_warn = _run_cli("audit", str(warn_only))
            self.assertEqual(p_warn.returncode, 0)
            p_strict = _run_cli("audit", str(warn_only), "--strict")
            self.assertEqual(p_strict.returncode, 1)

            p_missing = _run_cli("audit", str(root / "does-not-exist"))
            self.assertEqual(p_missing.returncode, 2)
            self.assertIn("error:", p_missing.stderr)

            p_bad_repo = _run_cli("audit", "--repo", str(root / "no-such-dir"))
            self.assertEqual(p_bad_repo.returncode, 2)

    def test_audit_formats_and_output_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ga = root / ".gitattributes"
            ga.write_bytes(b"\xef\xbb\xbf*.sh text eol=LF\r\n*.psd filter=lfs\r\n")
            sarif_out = root / "report.sarif"

            p_sarif = _run_cli("audit", str(ga), "--format", "sarif", "--output", str(sarif_out))
            self.assertEqual(p_sarif.returncode, 1)
            self.assertEqual(p_sarif.stdout, "")
            sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 24)
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 4)

            p_json = _run_cli("audit", str(ga), "--format", "json")
            self.assertEqual(p_json.returncode, 1)
            data = json.loads(p_json.stdout)
            self.assertEqual(data["schema_version"], 1)
            self.assertGreaterEqual(data["summary"]["errors"], 4)

            p_gh = _run_cli("audit", str(ga), "--format", "github")
            self.assertEqual(p_gh.returncode, 1)
            self.assertIn("::error file=", p_gh.stdout)

    def test_explain_nested_repo_text_and_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitattributes").write_bytes(b"* text=auto\n*.sh text eol=lf\n")
            sub = root / "windows"
            sub.mkdir()
            (sub / ".gitattributes").write_bytes(b"*.sh text eol=crlf\n")

            p_txt = _run_cli("explain", "windows/build.sh", "--repo", str(root))
            self.assertEqual(p_txt.returncode, 0)
            self.assertIn("eol: value=crlf", p_txt.stdout)
            self.assertIn("Overridden rules", p_txt.stdout)

            p_json = _run_cli("explain", "windows/build.sh", "--repo", str(root), "--format", "json")
            self.assertEqual(p_json.returncode, 0)
            data = json.loads(p_json.stdout)
            self.assertEqual(data["effective"]["eol"]["value"], "crlf")
            self.assertEqual(data["effective"]["eol"]["file"], "windows/.gitattributes")
            self.assertEqual(len(data["overrides"]), 3)
            eol_overrides = [ov for ov in data["overrides"] if ov["attribute"] == "eol"]
            self.assertEqual(len(eol_overrides), 1)
            self.assertEqual(eol_overrides[0]["previous"]["value"], "lf")
            self.assertEqual(eol_overrides[0]["winner"]["value"], "crlf")

    def test_fix_check_diff_and_in_place_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ga = Path(tmp) / ".gitattributes"
            ga.write_bytes(b"*.sh text eol=LF  \r\n*.psd filter=lfs")

            p_chk = _run_cli("fix", str(ga), "--check", "--diff")
            self.assertEqual(p_chk.returncode, 1)
            self.assertIn("--- a/", p_chk.stdout)

            p_apply = _run_cli("fix", str(ga), "--in-place")
            self.assertEqual(p_apply.returncode, 0)
            self.assertEqual(
                ga.read_bytes(),
                b"*.sh text eol=lf\n*.psd filter=lfs diff=lfs merge=lfs -text\n",
            )

            p_chk2 = _run_cli("fix", str(ga), "--check")
            self.assertEqual(p_chk2.returncode, 0)

    def test_action_yml_marketplace_and_injection_safety(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        desc = ""
        for line in action_text.splitlines():
            if line.startswith("description:"):
                desc = line.split(":", 1)[1].strip().strip('"')
                break
        self.assertTrue(desc, "action.yml missing description")
        self.assertLess(len(desc), 125, f"description too long ({len(desc)} >= 125)")
        self.assertIn("branding:", action_text)
        self.assertIn("icon:", action_text)
        self.assertIn("color:", action_text)
        run_block = action_text.split("run: |", 1)[1]
        self.assertNotIn("${{ inputs.", run_block)


if __name__ == "__main__":
    unittest.main()
