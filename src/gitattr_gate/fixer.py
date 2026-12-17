"""Deterministic, comment-preserving auto-fixer for .gitattributes files."""

from __future__ import annotations

from dataclasses import dataclass, field
import difflib
import os
import stat
from pathlib import Path
import tempfile
from typing import List, Tuple

from gitattr_gate.parser import DEFAULT_MAX_FILE_BYTES, parse_attr_token, parse_bytes
from gitattr_gate.rules import KNOWN_TYPOS


@dataclass
class FixResult:
    """Outcome of deterministically fixing a single .gitattributes file."""

    file_path: str
    changed: bool
    original_text: str
    fixed_text: str
    fixed_bytes: bytes
    actions: List[str] = field(default_factory=list)
    diff: str = ""


def _fix_rule_line(raw_line: str, line_no: int) -> Tuple[str, List[str]]:
    """Apply safe, deterministic mechanical fixes to a single rule line."""
    actions: List[str] = []
    line = raw_line

    stripped_right = line.rstrip(" \t")
    if stripped_right != line:
        line = stripped_right
        actions.append(f"L{line_no}: removed trailing whitespace")

    stripped = line.lstrip(" \t")
    if not stripped or stripped.startswith("#"):
        return line, actions

    lead_len = len(line) - len(stripped)
    lead = line[:lead_len]

    if stripped.startswith('"'):
        i = 1
        n = len(stripped)
        closed = False
        while i < n:
            if stripped[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if stripped[i] == '"':
                i += 1
                closed = True
                break
            i += 1
        if not closed:
            return line, actions
        raw_pattern = stripped[:i]
        rest = stripped[i:]
    else:
        i = 0
        n = len(stripped)
        while i < n:
            if stripped[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if stripped[i] in (" ", "\t"):
                break
            i += 1
        raw_pattern = stripped[:i]
        rest = stripped[i:]

    if not rest.strip():
        return line, actions

    sep_len = len(rest) - len(rest.lstrip(" \t"))
    sep = rest[:sep_len]
    tokens = rest[sep_len:].split()

    new_tokens: List[str] = []
    has_lfs_filter = False
    has_lfs_diff = False
    has_lfs_merge = False
    has_minus_text_or_binary = False
    has_positive_text = False

    for raw_tok in tokens:
        tok = parse_attr_token(raw_tok)
        updated = raw_tok

        if tok.kind != "invalid":
            if tok.name == "crlf":
                if tok.kind == "set":
                    updated = "text"
                    actions.append(f"L{line_no}: replaced deprecated `crlf` with `text`")
                elif tok.kind == "unset":
                    updated = "-text"
                    actions.append(f"L{line_no}: replaced deprecated `-crlf` with `-text`")

            elif tok.name == "eol" and tok.kind == "value" and tok.value:
                low = tok.value.lower()
                if low in ("lf", "crlf") and tok.value != low:
                    updated = f"eol={low}"
                    actions.append(f"L{line_no}: normalized `{raw_tok}` to `{updated}`")

            elif tok.name in KNOWN_TYPOS:
                canonical = KNOWN_TYPOS[tok.name]
                if tok.kind == "set":
                    updated = canonical
                elif tok.kind == "unset":
                    updated = f"-{canonical}"
                elif tok.kind == "unspecified":
                    updated = f"!{canonical}"
                elif tok.kind == "value":
                    updated = f"{canonical}={tok.value}"
                actions.append(f"L{line_no}: fixed typo `{raw_tok}` -> `{updated}`")

        final_tok = parse_attr_token(updated)
        if final_tok.name == "filter" and final_tok.value == "lfs":
            has_lfs_filter = True
        elif final_tok.name == "diff" and final_tok.value == "lfs":
            has_lfs_diff = True
        elif final_tok.name == "merge" and final_tok.value == "lfs":
            has_lfs_merge = True
        elif (final_tok.name == "text" and final_tok.kind == "unset") or (
            final_tok.name == "binary" and final_tok.kind == "set"
        ):
            has_minus_text_or_binary = True
        elif final_tok.name == "text" and (
            final_tok.kind == "set" or final_tok.value == "auto"
        ):
            has_positive_text = True

        new_tokens.append(updated)

    if has_lfs_filter and not has_positive_text:
        added_lfs: List[str] = []
        if not has_lfs_diff:
            new_tokens.append("diff=lfs")
            added_lfs.append("diff=lfs")
        if not has_lfs_merge:
            new_tokens.append("merge=lfs")
            added_lfs.append("merge=lfs")
        if not has_minus_text_or_binary:
            new_tokens.append("-text")
            added_lfs.append("-text")
        if added_lfs:
            actions.append(
                f"L{line_no}: completed Git LFS attributes ({', '.join(added_lfs)})"
            )

    rebuilt = f"{lead}{raw_pattern}{sep}{' '.join(new_tokens)}"
    return rebuilt, actions


def fix_bytes(data: bytes, file_path: str = ".gitattributes") -> FixResult:
    """Return deterministically fixed bytes and a unified diff."""
    pf = parse_bytes(data, file_path=file_path)
    if pf.decode_error:
        raise ValueError(
            f"Refusing to auto-fix {file_path}: {pf.decode_error}. Convert to valid UTF-8 first."
        )
    actions: List[str] = []

    raw_bytes = data
    if pf.has_bom:
        raw_bytes = raw_bytes[3:]
        actions.append("Stripped UTF-8 BOM")

    if pf.has_crlf:
        actions.append("Normalized CRLF line endings to LF")
    if pf.has_bare_cr:
        actions.append("Normalized bare CR line endings to LF")

    original_text = raw_bytes.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")

    fixed_lines: List[str] = []
    for idx, line in enumerate(pf.raw_lines, start=1):
        new_line, line_actions = _fix_rule_line(line, idx)
        fixed_lines.append(new_line)
        actions.extend(line_actions)

    if fixed_lines:
        fixed_text = "\n".join(fixed_lines) + "\n"
        if pf.missing_final_newline:
            actions.append("Added trailing LF newline at EOF")
    else:
        fixed_text = ""

    fixed_bytes = fixed_text.encode("utf-8")
    changed = fixed_bytes != data

    diff = ""
    if changed:
        orig_lines = original_text.splitlines(keepends=True)
        new_lines = fixed_text.splitlines(keepends=True)
        diff = "".join(
            difflib.unified_diff(
                orig_lines,
                new_lines,
                fromfile=f"a/{file_path}",
                tofile=f"b/{file_path}",
            )
        )

    return FixResult(
        file_path=file_path,
        changed=changed,
        original_text=original_text,
        fixed_text=fixed_text,
        fixed_bytes=fixed_bytes,
        actions=actions,
        diff=diff,
    )


def fix_file(
    path: Path,
    in_place: bool = False,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> FixResult:
    """Fix a .gitattributes file on disk, refusing to overwrite symlinks."""
    if in_place and path.is_symlink():
        raise ValueError(f"Refusing to modify symlink in-place: {path}")

    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(
            f"Refusing to fix {path}: file size ({size} bytes) exceeds limit ({max_bytes} bytes)."
        )

    data = path.read_bytes()
    result = fix_bytes(data, file_path=str(path))

    if in_place and result.changed:
        orig_mode = stat.S_IMODE(path.stat().st_mode)
        parent = path.parent
        fd, tmp_name = tempfile.mkstemp(prefix=".gitattr_gate_", dir=str(parent))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(result.fixed_bytes)
            os.chmod(tmp_name, orig_mode)
            os.replace(tmp_name, path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

    return result
