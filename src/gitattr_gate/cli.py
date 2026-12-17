"""Command-line interface for gitattr-gate."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
from typing import List, Optional, Sequence, Tuple

from gitattr_gate import __version__
from gitattr_gate.fixer import fix_file
from gitattr_gate.formatters import (
    format_explain_json,
    format_explain_text,
    format_github,
    format_json,
    format_sarif,
    format_text,
)
from gitattr_gate.matcher import explain_path
from gitattr_gate.parser import ParsedFile, parse_file
from gitattr_gate.rules import IGNORED_REPO_DIRS, RULE_CATALOG, audit_files


def _walk_gitattributes(scan_root: Path) -> List[Path]:
    """Safely walk scan_root for .gitattributes without following symlinks."""
    results: List[Path] = []
    resolved_root = scan_root.resolve()
    for dirpath, dirnames, filenames in os.walk(scan_root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in IGNORED_REPO_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        if ".gitattributes" in filenames:
            candidate = Path(dirpath) / ".gitattributes"
            if candidate.is_symlink():
                continue
            try:
                candidate.resolve().relative_to(resolved_root)
            except ValueError:
                continue
            if candidate.is_file():
                results.append(candidate)
    return results


def discover_gitattributes(
    paths: Sequence[str],
    repo_root: Optional[Path] = None,
) -> List[Tuple[Path, str]]:
    """Resolve target .gitattributes files and their repo-relative directories."""
    found: List[Tuple[Path, str]] = []
    seen: set[Path] = set()

    def add_file(p: Path, root: Optional[Path]) -> None:
        resolved = p.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        rel_dir = ""
        if root is not None:
            try:
                rel_parent = resolved.parent.relative_to(root.resolve()).as_posix()
                rel_dir = "" if rel_parent == "." else rel_parent
            except ValueError:
                rel_dir = ""
        found.append((p, rel_dir))

    if paths:
        for raw in paths:
            p = Path(raw)
            if p.is_dir():
                base = repo_root or p
                for sub in _walk_gitattributes(p):
                    add_file(sub, base)
            elif p.is_file():
                add_file(p, repo_root)
            else:
                raise FileNotFoundError(f"Path not found: {raw}")
    elif repo_root is not None:
        for sub in _walk_gitattributes(repo_root):
            add_file(sub, repo_root)
    else:
        default_file = Path(".gitattributes")
        if not default_file.is_file():
            raise FileNotFoundError(
                "No .gitattributes found in current directory. Pass a file path or --repo <dir>."
            )
        add_file(default_file, Path.cwd())

    return found


def _parse_ignore_list(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    codes = [item.strip().upper() for item in raw.split(",") if item.strip()]
    unknown = [c for c in codes if c not in RULE_CATALOG]
    if unknown:
        print(
            f"warning: unknown rule code(s) in --ignore: {', '.join(unknown)}",
            file=sys.stderr,
        )
    return codes


def _cmd_audit(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else None
    if repo_root is not None and not repo_root.is_dir():
        print(f"error: --repo directory not found: {args.repo}", file=sys.stderr)
        return 2

    try:
        targets = discover_gitattributes(args.paths, repo_root=repo_root)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("error: no .gitattributes files found.", file=sys.stderr)
        return 2

    parsed_files: List[ParsedFile] = []
    for path, rel_dir in targets:
        try:
            disp = f'{rel_dir}/.gitattributes' if (repo_root is not None and rel_dir) else ('.gitattributes' if repo_root is not None else str(path))
            parsed_files.append(parse_file(path, rel_dir=rel_dir, display_path=disp))
        except (OSError, ValueError) as exc:
            print(f"error: failed to read {path}: {exc}", file=sys.stderr)
            return 2

    ignore_codes = _parse_ignore_list(args.ignore)
    findings = audit_files(parsed_files, repo_root=repo_root, ignore_codes=ignore_codes)

    if args.format == "json":
        output = format_json(findings, files_scanned=len(parsed_files))
    elif args.format == "sarif":
        output = format_sarif(findings)
    elif args.format == "github":
        output = format_github(findings)
    else:
        output = format_text(findings, files_scanned=len(parsed_files))

    if args.output:
        try:
            Path(args.output).write_text(
                output + ("\n" if output and not output.endswith("\n") else ""),
                encoding="utf-8",
            )
        except OSError as exc:
            print(f"error: failed to write output file {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        if output:
            print(output)

    has_errors = any(f.severity == "error" for f in findings)
    has_warnings = any(f.severity == "warning" for f in findings)
    if has_errors or (args.strict and has_warnings):
        return 1
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve() if args.repo else None
    if repo_root is not None and not repo_root.is_dir():
        print(f"error: --repo directory not found: {args.repo}", file=sys.stderr)
        return 2

    files_arg = args.file if args.file else []
    try:
        targets = discover_gitattributes(files_arg, repo_root=repo_root)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("error: no .gitattributes files found.", file=sys.stderr)
        return 2

    parsed_files: List[ParsedFile] = []
    for path, rel_dir in targets:
        try:
            disp = f'{rel_dir}/.gitattributes' if (repo_root is not None and rel_dir) else ('.gitattributes' if repo_root is not None else str(path))
            parsed_files.append(parse_file(path, rel_dir=rel_dir, display_path=disp))
        except (OSError, ValueError) as exc:
            print(f"error: failed to read {path}: {exc}", file=sys.stderr)
            return 2

    res = explain_path(args.target_path, parsed_files)
    if args.format == "json":
        print(format_explain_json(res))
    else:
        print(format_explain_text(res))
    return 0


def _cmd_fix(args: argparse.Namespace) -> int:
    try:
        targets = discover_gitattributes(args.paths)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not targets:
        print("error: no .gitattributes files found.", file=sys.stderr)
        return 2

    any_changed = False
    for path, _ in targets:
        try:
            res = fix_file(path, in_place=args.in_place and not args.dry_run and not args.check)
        except (OSError, ValueError) as exc:
            print(f"error: failed to fix {path}: {exc}", file=sys.stderr)
            return 2

        if res.changed:
            any_changed = True
            mode = "fixed" if (args.in_place and not args.dry_run and not args.check) else "would fix"
            print(f"{path}: {mode} ({len(res.actions)} change(s))")
            for act in res.actions:
                print(f"  - {act}")
            if args.diff and res.diff:
                print(res.diff, end="" if res.diff.endswith("\n") else "\n")
        else:
            print(f"{path}: no deterministic fixes needed")

    if args.check and any_changed:
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gitattr-gate",
        description=(
            "Offline .gitattributes static auditor, precedence simulator, "
            "LFS/binary-corruption guard, and deterministic auto-fixer."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    sub = parser.add_subparsers(dest="command")

    p_audit = sub.add_parser("audit", help="Audit one or more .gitattributes files (or a repo).")
    p_audit.add_argument("paths", nargs="*", help="Path(s) to .gitattributes files or directories.")
    p_audit.add_argument("--repo", help="Repository root for nested discovery and binary/script checks (GA023/GA024).")
    p_audit.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        help="Output format (default: text).",
    )
    p_audit.add_argument("--strict", action="store_true", help="Exit 1 on warnings as well as errors.")
    p_audit.add_argument("--ignore", help="Comma-separated rule codes to ignore (e.g., GA004,GA022).")
    p_audit.add_argument("--output", "-o", help="Write formatted output to a file path.")
    p_audit.set_defaults(func=_cmd_audit)

    p_exp = sub.add_parser("explain", help="Simulate gitattributes(5) attribute resolution for a file path.")
    p_exp.add_argument("target_path", help="POSIX repo-relative file path to simulate (e.g., assets/logo.png).")
    p_exp.add_argument("-f", "--file", action="append", help="Explicit .gitattributes file(s) to load.")
    p_exp.add_argument("--repo", help="Repository root containing root and nested .gitattributes files.")
    p_exp.add_argument("--format", choices=("text", "json"), default="text", help="Output format (default: text).")
    p_exp.set_defaults(func=_cmd_explain)

    p_fix = sub.add_parser("fix", help="Deterministically fix mechanical .gitattributes issues.")
    p_fix.add_argument("paths", nargs="*", help="Path(s) to .gitattributes files or directories.")
    p_fix.add_argument("-i", "--in-place", action="store_true", help="Write fixes atomically back to disk.")
    p_fix.add_argument("--dry-run", action="store_true", help="Preview changes without modifying files.")
    p_fix.add_argument("--diff", action="store_true", help="Print a unified diff of proposed/applied changes.")
    p_fix.add_argument("--check", action="store_true", help="Exit 1 if any file requires fixes (CI mode).")
    p_fix.set_defaults(func=_cmd_fix)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 0
    return int(args.func(args))
