"""Exact gitattributes(5) parser with byte-level hygiene and Unicode checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import List, Optional, Tuple

# Default maximum .gitattributes file size (5 MiB) to prevent OOM DoS on untrusted repos.
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024

# Trojan Source bidirectional override & invisible formatting code points.
BIDI_AND_INVISIBLE_CHARS = frozenset(
    {
        "\u202a",  # LEFT-TO-RIGHT EMBEDDING
        "\u202b",  # RIGHT-TO-LEFT EMBEDDING
        "\u202c",  # POP DIRECTIONAL FORMATTING
        "\u202d",  # LEFT-TO-RIGHT OVERRIDE
        "\u202e",  # RIGHT-TO-LEFT OVERRIDE
        "\u2066",  # LEFT-TO-RIGHT ISOLATE
        "\u2067",  # RIGHT-TO-LEFT ISOLATE
        "\u2068",  # FIRST STRONG ISOLATE
        "\u2069",  # POP DIRECTIONAL ISOLATE
        "\u200b",  # ZERO WIDTH SPACE
        "\u200c",  # ZERO WIDTH NON-JOINER
        "\u200d",  # ZERO WIDTH JOINER
        "\u200e",  # LEFT-TO-RIGHT MARK
        "\u200f",  # RIGHT-TO-LEFT MARK
        "\ufeff",  # ZERO WIDTH NO-BREAK SPACE (mid-file BOM)
    }
)

# gitattributes(5): attribute names consist of non-whitespace characters,
# must not start with '-', and in Git proper are [A-Za-z0-9._-] (not starting with '-').
ATTR_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")


@dataclass(frozen=True)
class AttrToken:
    """Single attribute directive on a .gitattributes rule line."""

    raw: str
    kind: str  # "set" | "unset" | "unspecified" | "value" | "invalid"
    name: str
    value: Optional[str] = None


@dataclass(frozen=True)
class ParsedRule:
    """One parsed non-comment, non-empty line in a .gitattributes file."""

    file_path: str
    rel_dir: str  # POSIX relative directory containing this .gitattributes ("" for root)
    line_no: int
    raw_line: str
    pattern: str
    raw_pattern: str
    attributes: Tuple[AttrToken, ...]
    is_macro: bool = False
    macro_name: Optional[str] = None
    is_quoted_pattern: bool = False
    has_unclosed_quote: bool = False
    is_negated_pattern: bool = False
    has_trailing_slash: bool = False
    has_trailing_whitespace: bool = False
    hidden_unicode: Tuple[Tuple[int, str], ...] = ()  # (1-indexed col, codepoint hex)


@dataclass
class ParsedFile:
    """Complete parsed representation of a single .gitattributes file."""

    file_path: str
    rel_dir: str = ""
    has_bom: bool = False
    has_crlf: bool = False
    has_bare_cr: bool = False
    missing_final_newline: bool = False
    decode_error: Optional[str] = None
    raw_lines: List[str] = field(default_factory=list)
    rules: List[ParsedRule] = field(default_factory=list)
    comment_hidden_unicode: List[Tuple[int, int, str]] = field(default_factory=list)


def find_hidden_unicode(text: str) -> Tuple[Tuple[int, str], ...]:
    """Return 1-indexed (column, U+XXXX) for Trojan Source / invisible chars."""
    found: List[Tuple[int, str]] = []
    for idx, ch in enumerate(text, start=1):
        if ch in BIDI_AND_INVISIBLE_CHARS:
            found.append((idx, f"U+{ord(ch):04X}"))
    return tuple(found)


def _unescape_c_quoted(raw: str) -> Tuple[str, bool]:
    """Unescape a Git C-quoted pattern starting with '\"'.

    Returns (pattern_text, closed_ok).
    """
    out: List[str] = []
    i = 1
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == '"':
            return "".join(out), True
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            escape_map = {
                "n": "\n",
                "t": "\t",
                "r": "\r",
                "\\": "\\",
                '"': '"',
                " ": " ",
            }
            out.append(escape_map.get(nxt, nxt))
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), False


def _split_pattern_and_rest(line: str) -> Tuple[str, str, str, bool, bool]:
    """Split a non-empty, non-comment line into pattern and attribute remainder.

    Returns (pattern, raw_pattern, rest, is_quoted, has_unclosed_quote).
    """
    stripped = line.lstrip(" \t")
    if stripped.startswith('"'):
        i = 1
        n = len(stripped)
        while i < n:
            if stripped[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if stripped[i] == '"':
                raw_pat = stripped[: i + 1]
                pat, closed = _unescape_c_quoted(raw_pat)
                rest = stripped[i + 1 :]
                return pat, raw_pat, rest, True, not closed
            i += 1
        pat, _ = _unescape_c_quoted(stripped)
        return pat, stripped, "", True, True

    out: List[str] = []
    i = 0
    n = len(stripped)
    while i < n:
        ch = stripped[i]
        if ch == "\\" and i + 1 < n:
            nxt = stripped[i + 1]
            if nxt in (" ", "\t", "#", "!"):
                out.append(nxt)
            else:
                out.append("\\")
                out.append(nxt)
            i += 2
            continue
        if ch in (" ", "\t"):
            raw_pat = stripped[:i]
            return "".join(out), raw_pat, stripped[i:], False, False
        out.append(ch)
        i += 1
    return "".join(out), stripped, "", False, False


def parse_attr_token(token: str) -> AttrToken:
    """Parse a single attribute token according to gitattributes(5)."""
    if not token:
        return AttrToken(raw=token, kind="invalid", name="")

    if token.startswith("!"):
        name = token[1:]
        if not name or not ATTR_NAME_RE.match(name):
            return AttrToken(raw=token, kind="invalid", name=name)
        return AttrToken(raw=token, kind="unspecified", name=name)

    if token.startswith("-"):
        name = token[1:]
        if not name or not ATTR_NAME_RE.match(name):
            return AttrToken(raw=token, kind="invalid", name=name)
        return AttrToken(raw=token, kind="unset", name=name)

    if "=" in token:
        name, value = token.split("=", 1)
        if not name or not ATTR_NAME_RE.match(name):
            return AttrToken(raw=token, kind="invalid", name=name, value=value)
        return AttrToken(raw=token, kind="value", name=name, value=value)

    if not ATTR_NAME_RE.match(token):
        return AttrToken(raw=token, kind="invalid", name=token)
    return AttrToken(raw=token, kind="set", name=token)


def parse_bytes(
    data: bytes,
    file_path: str = ".gitattributes",
    rel_dir: str = "",
) -> ParsedFile:
    """Parse raw bytes of a .gitattributes file."""
    result = ParsedFile(file_path=file_path, rel_dir=rel_dir.strip("/"))

    if data.startswith(b"\xef\xbb\xbf"):
        result.has_bom = True
        data = data[3:]

    if b"\r\n" in data:
        result.has_crlf = True
    if re.search(rb"\r(?!\n)", data):
        result.has_bare_cr = True

    if data and not data.endswith((b"\n", b"\r")):
        result.missing_final_newline = True

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        result.decode_error = f"Invalid UTF-8 at byte {exc.start}: {exc.reason}"
        text = data.decode("utf-8", errors="replace")

    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    result.raw_lines = lines

    for line_no, raw_line in enumerate(lines, start=1):
        hidden = find_hidden_unicode(raw_line)
        stripped = raw_line.strip(" \t")
        if not stripped:
            continue
        if stripped.startswith("#"):
            for col, cp in hidden:
                result.comment_hidden_unicode.append((line_no, col, cp))
            continue

        has_trailing_ws = raw_line.endswith((" ", "\t"))
        pattern, raw_pattern, rest, is_quoted, has_unclosed_quote = (
            _split_pattern_and_rest(raw_line)
        )

        is_macro = False
        macro_name: Optional[str] = None
        if not is_quoted and raw_pattern.startswith("[attr]"):
            is_macro = True
            macro_name = raw_pattern[len("[attr]") :]

        is_negated = (
            not is_macro
            and not is_quoted
            and raw_pattern.startswith("!")
        )
        has_trailing_slash = (
            not is_macro
            and len(pattern) > 0
            and pattern.endswith("/")
        )

        attr_tokens: List[AttrToken] = []
        for tok in rest.split():
            attr_tokens.append(parse_attr_token(tok))

        result.rules.append(
            ParsedRule(
                file_path=file_path,
                rel_dir=result.rel_dir,
                line_no=line_no,
                raw_line=raw_line,
                pattern=pattern,
                raw_pattern=raw_pattern,
                attributes=tuple(attr_tokens),
                is_macro=is_macro,
                macro_name=macro_name,
                is_quoted_pattern=is_quoted,
                has_unclosed_quote=has_unclosed_quote,
                is_negated_pattern=is_negated,
                has_trailing_slash=has_trailing_slash,
                has_trailing_whitespace=has_trailing_ws,
                hidden_unicode=hidden,
            )
        )

    return result


def parse_file(
    path: Path,
    rel_dir: str = "",
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
    display_path: Optional[str] = None,
) -> ParsedFile:
    """Read and parse a .gitattributes file from disk with a size safety bound."""
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(
            f"Refusing to parse {path}: file size ({size} bytes) exceeds limit ({max_bytes} bytes)."
        )
    data = path.read_bytes()
    return parse_bytes(data, file_path=display_path or str(path), rel_dir=rel_dir)
