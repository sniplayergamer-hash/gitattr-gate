"""Pure-Python gitattributes(5) glob matcher and precedence simulator."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
import re
from typing import Dict, List, Optional, Sequence, Tuple

from gitattr_gate.parser import AttrToken, ParsedFile

# Built-in Git macro defined by gitattributes(5):
# [attr]binary -diff -merge -text
BUILTIN_MACROS: Dict[str, Tuple[AttrToken, ...]] = {
    "binary": (
        AttrToken(raw="-diff", kind="unset", name="diff"),
        AttrToken(raw="-merge", kind="unset", name="merge"),
        AttrToken(raw="-text", kind="unset", name="text"),
    )
}

MAX_MACRO_DEPTH = 16


def _glob_segment_to_regex(seg: str) -> str:
    """Translate a single path segment (no '/') glob into a linear-time regex."""
    out: List[str] = []
    i = 0
    n = len(seg)
    while i < n:
        ch = seg[i]
        if ch == "\\" and i + 1 < n:
            out.append(re.escape(seg[i + 1]))
            i += 2
            continue
        if ch == "*":
            while i + 1 < n and seg[i + 1] == "*":
                i += 1
            out.append("[^/]*")
            i += 1
            continue
        if ch == "?":
            out.append("[^/]")
            i += 1
            continue
        if ch == "[":
            j = i + 1
            if j < n and seg[j] in ("!", "^"):
                j += 1
            if j < n and seg[j] == "]":
                j += 1
            while j < n and seg[j] != "]":
                if seg[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                j += 1
            if j < n and seg[j] == "]":
                inner = seg[i + 1 : j]
                if inner.startswith("!"):
                    inner = "^" + inner[1:]
                # Validate character class before emitting so malformed ranges
                # like [z-a] or trailing backslash never crash re.compile.
                candidate = f"(?!/)([{inner}])"
                try:
                    re.compile(candidate)
                except re.error:
                    out.append(re.escape("["))
                    i += 1
                else:
                    out.append(candidate)
                    i = j + 1
                continue
            out.append(re.escape("["))
            i += 1
            continue
        out.append(re.escape(ch))
        i += 1
    return "".join(out)


@lru_cache(maxsize=4096)
def compile_gitattr_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a gitattributes(5) pattern into a linear-time cached regex."""
    if not pattern:
        return re.compile(r"(?!x)x")

    has_slash = "/" in pattern
    clean = pattern[1:] if pattern.startswith("/") else pattern

    if not has_slash:
        seg_rx = _glob_segment_to_regex(clean)
        try:
            return re.compile(rf"^(?:.*/)?{seg_rx}$")
        except re.error:
            return re.compile(r"(?!x)x")

    raw_segments = clean.split("/")
    segments: List[str] = []
    for seg in raw_segments:
        if seg == "**" and segments and segments[-1] == "**":
            continue
        segments.append(seg)

    parts: List[str] = ["^"]
    num_segs = len(segments)
    for idx, seg in enumerate(segments):
        is_last = idx == num_segs - 1
        if seg == "**":
            if is_last:
                if idx == 0:
                    parts.append(".*")
                else:
                    parts.append("(?:/.*)?")
            elif idx == 0:
                parts.append("(?:.+/)?")
            else:
                parts.append("(?:/|/.+/)")
        else:
            if idx > 0 and segments[idx - 1] != "**":
                parts.append("/")
            parts.append(_glob_segment_to_regex(seg))

    parts.append("$")
    try:
        return re.compile("".join(parts))
    except re.error:
        return re.compile(r"(?!x)x")


def match_path(pattern: str, rel_path: str, rule_rel_dir: str = "") -> bool:
    """Return True if a gitattributes pattern matches a POSIX repo-relative path."""
    norm_path = rel_path.replace("\\", "/").lstrip("/")
    norm_dir = rule_rel_dir.replace("\\", "/").strip("/")

    if norm_dir:
        prefix = norm_dir + "/"
        if not norm_path.startswith(prefix):
            return False
        local_path = norm_path[len(prefix) :]
    else:
        local_path = norm_path

    if not local_path:
        return False

    if pattern.endswith("/"):
        return False

    regex = compile_gitattr_pattern(pattern)
    return regex.match(local_path) is not None


@dataclass(frozen=True)
class TraceEntry:
    """Single attribute assignment recorded during explain simulation."""

    file_path: str
    line_no: int
    pattern: str
    attr_name: str
    kind: str  # "set" | "unset" | "unspecified" | "value"
    value: Optional[str] = None
    via_macro: Optional[str] = None


@dataclass
class ExplainResult:
    """Resolved attributes and full precedence trace for a single file path."""

    target_path: str
    effective: Dict[str, TraceEntry] = field(default_factory=dict)
    trace: List[TraceEntry] = field(default_factory=list)
    overrides: List[Tuple[TraceEntry, TraceEntry]] = field(default_factory=list)


def _expand_token(
    token: AttrToken,
    macros: Dict[str, Tuple[AttrToken, ...]],
    depth: int = 0,
    seen: Optional[frozenset[str]] = None,
) -> List[Tuple[AttrToken, Optional[str]]]:
    """Expand a macro token according to gitattributes(5) rules."""
    if token.kind == "invalid":
        return []

    seen = seen or frozenset()
    if (
        token.name not in macros
        or depth >= MAX_MACRO_DEPTH
        or token.name in seen
        or token.kind == "value"
    ):
        return [(token, None)]

    expanded: List[Tuple[AttrToken, Optional[str]]] = [(token, None)]
    next_seen = seen | {token.name}

    for sub in macros[token.name]:
        if sub.kind == "invalid":
            continue
        if token.kind == "set":
            derived = sub
        elif token.kind == "unset":
            if sub.kind == "set":
                derived = AttrToken(raw=f"-{sub.name}", kind="unset", name=sub.name)
            elif sub.kind == "unset":
                derived = AttrToken(raw=sub.name, kind="set", name=sub.name)
            elif sub.kind == "value":
                derived = AttrToken(raw=f"-{sub.name}", kind="unset", name=sub.name)
            else:
                derived = sub
        else:
            derived = AttrToken(raw=f"!{sub.name}", kind="unspecified", name=sub.name)

        sub_expanded = _expand_token(derived, macros, depth + 1, next_seen)
        for item, inner_macro in sub_expanded:
            expanded.append((item, inner_macro or token.name))

    return expanded


def explain_path(
    target_path: str,
    parsed_files: Sequence[ParsedFile],
) -> ExplainResult:
    """Simulate gitattributes(5) evaluation for target_path across files."""
    norm_target = target_path.replace("\\", "/").lstrip("/")
    result = ExplainResult(target_path=norm_target)

    ordered_files = sorted(
        parsed_files,
        key=lambda pf: (0 if not pf.rel_dir else pf.rel_dir.count("/") + 1, pf.rel_dir),
    )

    macros: Dict[str, Tuple[AttrToken, ...]] = dict(BUILTIN_MACROS)

    for pf in ordered_files:
        is_root = pf.rel_dir == ""
        for rule in pf.rules:
            if rule.is_macro:
                if is_root and rule.macro_name:
                    macros[rule.macro_name] = rule.attributes
                continue

            if rule.is_negated_pattern or rule.has_trailing_slash or rule.has_unclosed_quote:
                continue

            if not match_path(rule.pattern, norm_target, rule.rel_dir):
                continue

            for tok in rule.attributes:
                for exp_tok, via_macro in _expand_token(tok, macros):
                    entry = TraceEntry(
                        file_path=rule.file_path,
                        line_no=rule.line_no,
                        pattern=rule.pattern,
                        attr_name=exp_tok.name,
                        kind=exp_tok.kind,
                        value=exp_tok.value,
                        via_macro=via_macro,
                    )
                    result.trace.append(entry)
                    prev = result.effective.get(exp_tok.name)
                    if prev is not None:
                        result.overrides.append((prev, entry))
                    if exp_tok.kind == "unspecified":
                        result.effective.pop(exp_tok.name, None)
                    else:
                        result.effective[exp_tok.name] = entry

    return result
