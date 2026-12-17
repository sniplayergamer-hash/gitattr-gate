"""Static, security, and repository-aware audit rules for .gitattributes."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from gitattr_gate.matcher import BUILTIN_MACROS, explain_path
from gitattr_gate.parser import AttrToken, ParsedFile, ParsedRule

# Built-in Git diff drivers documented in gitattributes(5)
BUILTIN_DIFF_DRIVERS: frozenset[str] = frozenset(
    {
        "ada",
        "bash",
        "bibtex",
        "cpp",
        "csharp",
        "css",
        "dts",
        "elixir",
        "fortran",
        "fountain",
        "golang",
        "html",
        "java",
        "kotlin",
        "lfs",
        "markdown",
        "matlab",
        "objc",
        "pascal",
        "perl",
        "php",
        "python",
        "ruby",
        "rust",
        "scheme",
        "tex",
    }
)

# Built-in Git merge drivers documented in gitattributes(5)
BUILTIN_MERGE_DRIVERS: frozenset[str] = frozenset(
    {
        "binary",
        "lfs",
        "text",
        "union",
    }
)

# Known safe filter drivers (only Git LFS is universal)
KNOWN_FILTER_DRIVERS: frozenset[str] = frozenset({"lfs"})

# Git boolean attributes where `=true` / `=false` is NOT valid boolean syntax
# (Note: `text=auto` IS valid; `linguist-*=true/false` IS valid for GitHub Linguist)
GIT_STRICT_BOOL_ATTRS: frozenset[str] = frozenset(
    {
        "binary",
        "export-ignore",
        "export-subst",
        "ident",
        "text",
    }
)

# Common mechanical typos -> canonical attribute name
KNOWN_TYPOS: Dict[str, str] = {
    "export_ignore": "export-ignore",
    "export_subst": "export-subst",
    "linguist-vendor": "linguist-vendored",
    "linguist-generate": "linguist-generated",
    "linguist-doc": "linguist-documentation",
    "linguist_vendored": "linguist-vendored",
    "linguist_generated": "linguist-generated",
    "linguist_documentation": "linguist-documentation",
    "linguist_detectable": "linguist-detectable",
    "working_tree_encoding": "working-tree-encoding",
}

# Common binary file extensions for --repo corruption checks
BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".tiff",
        ".pdf",
        ".zip",
        ".gz",
        ".tar",
        ".bz2",
        ".xz",
        ".7z",
        ".rar",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".wav",
        ".ogg",
        ".webm",
        ".mov",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".wasm",
        ".class",
        ".jar",
        ".pyc",
        ".sqlite",
        ".db",
    }
)

# Unix shell/hook scripts that break under CRLF
UNIX_SCRIPT_EXTENSIONS: frozenset[str] = frozenset({".sh", ".bash", ".zsh"})
UNIX_SCRIPT_NAMES: frozenset[str] = frozenset({"gradlew", "mvnw"})

IGNORED_REPO_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox"}
)


@dataclass(frozen=True)
class RuleMeta:
    """Static metadata for SARIF and documentation."""

    code: str
    name: str
    default_severity: str  # "error" | "warning" | "info"
    summary: str


RULE_CATALOG: Dict[str, RuleMeta] = {
    "GA001": RuleMeta("GA001", "utf8-bom", "error", "UTF-8 BOM corrupts the first pattern in .gitattributes."),
    "GA002": RuleMeta("GA002", "crlf-line-endings", "error", "CRLF or bare CR line endings inside .gitattributes."),
    "GA003": RuleMeta("GA003", "invalid-utf8", "error", "Invalid UTF-8 byte sequence in .gitattributes."),
    "GA004": RuleMeta("GA004", "missing-final-newline", "info", "File does not end with a trailing newline."),
    "GA005": RuleMeta("GA005", "trailing-whitespace", "warning", "Trailing whitespace at end of rule line."),
    "GA006": RuleMeta("GA006", "negated-pattern", "error", "Negated patterns (!pattern) are forbidden in gitattributes(5)."),
    "GA007": RuleMeta("GA007", "trailing-slash-dir", "error", "Directory patterns ending with '/' never match files in gitattributes(5)."),
    "GA008": RuleMeta("GA008", "unclosed-quote", "error", "Unclosed double-quoted pattern."),
    "GA009": RuleMeta("GA009", "missing-attributes", "error", "Pattern has no attributes assigned."),
    "GA010": RuleMeta("GA010", "invalid-attribute-syntax", "error", "Invalid attribute token syntax."),
    "GA011": RuleMeta("GA011", "nested-macro", "error", "[attr] macros are only allowed in top-level .gitattributes."),
    "GA012": RuleMeta("GA012", "deprecated-crlf", "warning", "Deprecated 'crlf' attribute; use 'text' / '-text' instead."),
    "GA013": RuleMeta("GA013", "invalid-eol-value", "error", "Invalid 'eol=' value; Git requires lowercase 'lf' or 'crlf'."),
    "GA014": RuleMeta("GA014", "invalid-boolean-value", "error", "Boolean Git attribute set with '=true'/'=false' instead of attr/-attr."),
    "GA015": RuleMeta("GA015", "attribute-typo", "warning", "Likely typo in standard Git or GitHub Linguist attribute name."),
    "GA016": RuleMeta("GA016", "conflicting-attributes", "warning", "Contradictory attributes combined on the same rule line."),
    "GA017": RuleMeta("GA017", "incomplete-lfs-rule", "error", "Git LFS rule missing required diff=lfs, merge=lfs, or -text."),
    "GA018": RuleMeta("GA018", "forced-text-catchall", "warning", "Catch-all '* text' forces EOL conversion on all files without binary exclusions."),
    "GA019": RuleMeta("GA019", "catchall-shadows-earlier", "error", "Catch-all '*' rule placed after specific rules overrides them (last-match-wins)."),
    "GA020": RuleMeta("GA020", "duplicate-pattern-attr", "warning", "Duplicate pattern redefines the same attribute in the same file."),
    "GA021": RuleMeta("GA021", "hidden-unicode", "error", "Hidden Unicode / Trojan Source bidi control character detected."),
    "GA022": RuleMeta("GA022", "custom-external-driver", "warning", "Custom external filter/diff/merge driver requires .git/config security review."),
    "GA023": RuleMeta("GA023", "repo-binary-as-text", "error", "Binary file in repository resolves to forced 'text' without binary/-text protection."),
    "GA024": RuleMeta("GA024", "repo-unix-script-crlf", "warning", "Unix shell/hook script in repository resolves to 'eol=crlf'."),
}


@dataclass(frozen=True)
class Finding:
    """Single diagnostic finding produced by audit rules."""

    code: str
    severity: str  # "error" | "warning" | "info"
    file_path: str
    line_no: int
    message: str
    hint: str = ""
    column: int = 1


def _is_binary_bytes(path: Path) -> bool:
    """Heuristic null-byte check on first 8 KiB for unknown extensions."""
    try:
        with path.open("rb") as fh:
            chunk = fh.read(8192)
        return b"\x00" in chunk
    except OSError:
        return False


def _audit_single_file(pf: ParsedFile, ignore_codes: Set[str]) -> List[Finding]:
    findings: List[Finding] = []

    def add(
        code: str,
        line_no: int,
        message: str,
        hint: str = "",
        column: int = 1,
    ) -> None:
        if code in ignore_codes:
            return
        meta = RULE_CATALOG[code]
        findings.append(
            Finding(
                code=code,
                severity=meta.default_severity,
                file_path=pf.file_path,
                line_no=line_no,
                message=message,
                hint=hint,
                column=column,
            )
        )

    # File-level hygiene
    if pf.has_bom:
        add(
            "GA001",
            1,
            "File starts with a UTF-8 BOM (EF BB BF), which corrupts the first pattern in Git.",
            "Strip the UTF-8 BOM and save as plain UTF-8 (or run `gitattr-gate fix`).",
        )

    if pf.has_crlf or pf.has_bare_cr:
        kind = "CRLF (\\r\\n)" if pf.has_crlf else "bare CR (\\r)"
        add(
            "GA002",
            1,
            f"File uses {kind} line endings, which can corrupt trailing attributes on Unix.",
            "Convert .gitattributes itself to LF line endings (or run `gitattr-gate fix`).",
        )

    if pf.decode_error:
        add(
            "GA003",
            1,
            f"File contains invalid UTF-8 bytes ({pf.decode_error}).",
            "Re-save .gitattributes as valid UTF-8.",
        )

    if pf.missing_final_newline and pf.raw_lines:
        add(
            "GA004",
            len(pf.raw_lines),
            "File is missing a trailing newline at EOF.",
            "Add a final LF newline (or run `gitattr-gate fix`).",
        )

    for line_no, col, cp in pf.comment_hidden_unicode:
        add(
            "GA021",
            line_no,
            f"Hidden Unicode / bidi control character {cp} found in comment at column {col}.",
            "Remove invisible or bidirectional override characters.",
            column=col,
        )

    # Track file-level state for shadowing, duplicates, and catch-all checks
    has_binary_exclusion = False
    forced_text_catchall_lines: List[int] = []
    # Map attr_name -> first line_no where a specific (non-'*') rule set it
    specific_attr_lines: Dict[str, Tuple[int, str]] = {}
    # Map (pattern, attr_name) -> first line_no
    seen_pattern_attrs: Dict[Tuple[str, str], int] = {}

    is_nested = pf.rel_dir != ""

    for rule in pf.rules:
        for col, cp in rule.hidden_unicode:
            add(
                "GA021",
                rule.line_no,
                f"Hidden Unicode / bidi control character {cp} found at column {col}.",
                "Remove invisible or bidirectional override characters.",
                column=col,
            )

        if rule.has_trailing_whitespace:
            add(
                "GA005",
                rule.line_no,
                "Rule line has trailing whitespace.",
                "Remove trailing spaces/tabs (or run `gitattr-gate fix`).",
            )

        if rule.has_unclosed_quote:
            add(
                "GA008",
                rule.line_no,
                f"Unclosed double quote in pattern `{rule.raw_pattern}`.",
                "Close the quoted pattern with a matching double quote `\"`.",
            )

        if rule.is_negated_pattern:
            add(
                "GA006",
                rule.line_no,
                f"Negated pattern `{rule.raw_pattern}` is forbidden in gitattributes(5).",
                "Remove leading `!` and unset the attribute instead (e.g., `*.png -text`).",
            )

        if rule.has_trailing_slash:
            add(
                "GA007",
                rule.line_no,
                f"Directory pattern `{rule.pattern}` ending with `/` never matches files in Git.",
                f"Use `{rule.pattern}**` to match all files inside the directory.",
            )

        if rule.is_macro:
            if is_nested:
                add(
                    "GA011",
                    rule.line_no,
                    f"Macro `{rule.raw_pattern}` is defined in nested `{pf.rel_dir}/.gitattributes` and will be ignored by Git.",
                    "Move `[attr]` macro definitions to the repository root `.gitattributes`.",
                )
            if not rule.attributes:
                add(
                    "GA009",
                    rule.line_no,
                    f"Macro `{rule.raw_pattern}` defines no attributes.",
                    "Provide at least one attribute after the macro name.",
                )
            continue

        if not rule.attributes:
            add(
                "GA009",
                rule.line_no,
                f"Pattern `{rule.raw_pattern}` has no attributes assigned.",
                "Add one or more attributes (e.g., `text`, `binary`, `eol=lf`) or remove the line.",
            )
            continue

        # Inspect tokens on this rule
        attr_map: Dict[str, AttrToken] = {}
        has_lfs_filter = False
        has_lfs_diff = False
        has_lfs_merge = False
        has_minus_text_or_binary = False
        has_positive_text = False
        has_eol = False

        for tok in rule.attributes:
            if tok.kind == "invalid":
                add(
                    "GA010",
                    rule.line_no,
                    f"Invalid attribute token `{tok.raw}`.",
                    "Attribute names must match `[A-Za-z0-9_][A-Za-z0-9._-]*`.",
                )
                continue

            attr_map[tok.name] = tok

            # GA012: deprecated crlf
            if tok.name == "crlf":
                replacement = "text" if tok.kind == "set" else "-text" if tok.kind == "unset" else "text"
                add(
                    "GA012",
                    rule.line_no,
                    f"Deprecated attribute `{tok.raw}` used.",
                    f"Replace `{tok.raw}` with `{replacement}` (or run `gitattr-gate fix`).",
                )

            # GA013: eol value validation
            if tok.name == "eol":
                has_eol = True
                if tok.kind == "value":
                    if tok.value not in ("lf", "crlf"):
                        suggestion = tok.value.lower() if tok.value and tok.value.lower() in ("lf", "crlf") else "lf"
                        add(
                            "GA013",
                            rule.line_no,
                            f"Invalid `eol={tok.value}` value; Git only recognizes lowercase `lf` or `crlf`.",
                            f"Change to `eol={suggestion}` (or run `gitattr-gate fix`).",
                        )
                elif tok.kind == "set":
                    add(
                        "GA013",
                        rule.line_no,
                        "Bare `eol` without a value has no effect; specify `eol=lf` or `eol=crlf`.",
                        "Use `eol=lf` or `eol=crlf`.",
                    )

            # GA014: invalid boolean '=true'/'=false' on strict Git boolean attributes
            if tok.kind == "value" and tok.name in GIT_STRICT_BOOL_ATTRS:
                val_low = (tok.value or "").lower()
                if tok.name == "text" and tok.value == "auto":
                    pass  # valid!
                elif val_low in ("true", "false", "yes", "no", "1", "0"):
                    fix_tok = tok.name if val_low in ("true", "yes", "1") else f"-{tok.name}"
                    add(
                        "GA014",
                        rule.line_no,
                        f"`{tok.raw}` sets a string value instead of boolean `{fix_tok}` in gitattributes(5).",
                        f"Use `{fix_tok}` instead of `{tok.raw}`.",
                    )

            # GA015: known typos
            if tok.name in KNOWN_TYPOS:
                canonical = KNOWN_TYPOS[tok.name]
                add(
                    "GA015",
                    rule.line_no,
                    f"Attribute `{tok.name}` looks like a typo for `{canonical}`.",
                    f"Rename `{tok.name}` to `{canonical}` (or run `gitattr-gate fix`).",
                )

            # GA022: custom external filter / diff / merge drivers
            if tok.kind == "value" and tok.value:
                if tok.name == "filter" and tok.value not in KNOWN_FILTER_DRIVERS:
                    add(
                        "GA022",
                        rule.line_no,
                        f"Custom external `filter={tok.value}` driver declared.",
                        "Verify the corresponding smudge/clean commands in `.git/config` before trusting this repository.",
                    )
                elif tok.name == "diff" and tok.value not in BUILTIN_DIFF_DRIVERS:
                    add(
                        "GA022",
                        rule.line_no,
                        f"Custom external `diff={tok.value}` driver declared.",
                        "Verify any external `textconv` or diff command configured for this driver.",
                    )
                elif tok.name == "merge" and tok.value not in BUILTIN_MERGE_DRIVERS:
                    add(
                        "GA022",
                        rule.line_no,
                        f"Custom external `merge={tok.value}` driver declared.",
                        "Verify the external merge driver command configured in `.git/config`.",
                    )

            # Track LFS & text/binary combinations
            if tok.name == "filter" and tok.kind == "value" and tok.value == "lfs":
                has_lfs_filter = True
            if tok.name == "diff" and tok.kind == "value" and tok.value == "lfs":
                has_lfs_diff = True
            if tok.name == "merge" and tok.kind == "value" and tok.value == "lfs":
                has_lfs_merge = True
            if (tok.name == "text" and tok.kind == "unset") or (
                tok.name == "binary" and tok.kind == "set"
            ):
                has_minus_text_or_binary = True
                if rule.pattern != "*":
                    has_binary_exclusion = True
            if tok.name == "text" and (tok.kind == "set" or (tok.kind == "value" and tok.value == "auto")):
                has_positive_text = True

            # GA020: duplicate pattern redefining same attribute
            key = (rule.pattern, tok.name)
            if key in seen_pattern_attrs:
                add(
                    "GA020",
                    rule.line_no,
                    f"Pattern `{rule.pattern}` redefines attribute `{tok.name}` (previously set on line {seen_pattern_attrs[key]}).",
                    "Merge duplicate pattern lines or remove the shadowed definition.",
                )
            else:
                seen_pattern_attrs[key] = rule.line_no

        # GA016: conflicting attributes on same line
        if has_minus_text_or_binary and has_positive_text:
            add(
                "GA016",
                rule.line_no,
                f"Rule `{rule.pattern}` combines `text` with `-text`/`binary` on the same line.",
                "Choose either `text`/`text=auto` or `-text`/`binary`.",
            )
        if has_minus_text_or_binary and has_eol:
            add(
                "GA016",
                rule.line_no,
                f"Rule `{rule.pattern}` combines `-text`/`binary` with `eol=...` (contradictory).",
                "Remove `eol=...` from binary rules or remove `-text`/`binary`.",
            )
        if has_lfs_filter and has_positive_text:
            add(
                "GA016",
                rule.line_no,
                f"Git LFS rule `{rule.pattern}` enables `text`, which can corrupt LFS pointer/binary files.",
                "Use `-text` instead of `text` on Git LFS rules.",
            )

        # GA017: incomplete Git LFS triplet
        if has_lfs_filter:
            missing: List[str] = []
            if not has_lfs_diff:
                missing.append("diff=lfs")
            if not has_lfs_merge:
                missing.append("merge=lfs")
            if not has_minus_text_or_binary:
                missing.append("-text")
            if missing:
                add(
                    "GA017",
                    rule.line_no,
                    f"Incomplete Git LFS rule for `{rule.pattern}`: missing {', '.join(missing)}.",
                    f"Add `{' '.join(missing)}` to complete the Git LFS attribute set (or run `gitattr-gate fix`).",
                )

        # Track catch-all '*' rules for GA018 and GA019
        is_catchall = rule.pattern in ("*", "**", "/**")
        if is_catchall:
            # Check if forced `* text` (not text=auto)
            text_tok = attr_map.get("text")
            if text_tok is not None and text_tok.kind == "set":
                forced_text_catchall_lines.append(rule.line_no)

            # GA019: catch-all placed after specific rules setting overlapping attrs
            effective_catchall_attrs: Set[str] = set(attr_map.keys())
            if "binary" in attr_map and attr_map["binary"].kind == "set":
                for sub in BUILTIN_MACROS["binary"]:
                    effective_catchall_attrs.add(sub.name)

            shadowed: List[str] = []
            for attr_name in sorted(effective_catchall_attrs):
                if attr_name in specific_attr_lines:
                    prev_line, prev_pat = specific_attr_lines[attr_name]
                    shadowed.append(f"`{prev_pat}` (line {prev_line}, attr `{attr_name}`)")
            if shadowed:
                sample_str = ", ".join(shadowed[:3])
                more = f" (+{len(shadowed) - 3} more)" if len(shadowed) > 3 else ""
                add(
                    "GA019",
                    rule.line_no,
                    f"Catch-all `{rule.pattern}` overrides earlier specific rule(s): {sample_str}{more} (last-match-wins).",
                    "Move the catch-all `*` default rule to the top of `.gitattributes` before specific overrides.",
                )
        else:
            # Record specific rule attributes for GA019 detection
            eff_names: Set[str] = set(attr_map.keys())
            if "binary" in attr_map and attr_map["binary"].kind == "set":
                for sub in BUILTIN_MACROS["binary"]:
                    eff_names.add(sub.name)
            for attr_name in eff_names:
                if attr_name not in specific_attr_lines:
                    specific_attr_lines[attr_name] = (rule.line_no, rule.pattern)

    # GA018: forced `* text` without any binary exclusion in this file
    if forced_text_catchall_lines and not has_binary_exclusion:
        for line_no in forced_text_catchall_lines:
            add(
                "GA018",
                line_no,
                "Catch-all `* text` forces EOL conversion on all files with no `binary`/`-text` exclusions.",
                "Use `* text=auto` instead of `* text`, or add explicit `binary` rules for binary extensions.",
            )

    return findings


def _audit_repo_files(
    repo_root: Path,
    parsed_files: Sequence[ParsedFile],
    ignore_codes: Set[str],
    max_files: int = 10000,
) -> List[Finding]:
    """Verify actual repository files against resolved .gitattributes rules."""
    findings: List[Finding] = []
    if "GA023" in ignore_codes and "GA024" in ignore_codes:
        return findings

    scanned = 0
    resolved_root = repo_root.resolve()
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in IGNORED_REPO_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if scanned >= max_files:
                return findings
            path = Path(dirpath) / fname
            if path.is_symlink() or not path.is_file():
                continue
            try:
                rel = path.resolve().relative_to(resolved_root)
            except ValueError:
                continue

            scanned += 1
            rel_posix = rel.as_posix()
            suffix = path.suffix.lower()
            name_lower = path.name.lower()

            is_known_binary = suffix in BINARY_EXTENSIONS
            is_unix_script = (
                suffix in UNIX_SCRIPT_EXTENSIONS
                or name_lower in UNIX_SCRIPT_NAMES
                or (len(rel.parts) >= 2 and rel.parts[0] == ".husky")
            )

            exp = explain_path(rel_posix, parsed_files)
            text_entry = exp.effective.get("text")
            eol_entry = exp.effective.get("eol")

            is_binary_file = is_known_binary
            if (
                not is_binary_file
                and "GA023" not in ignore_codes
                and text_entry is not None
                and text_entry.kind == "set"
            ):
                is_binary_file = _is_binary_bytes(path)

            if not is_binary_file and not is_unix_script:
                continue

            # GA023: binary file resolving to forced `text` (kind == "set")
            if (
                "GA023" not in ignore_codes
                and is_binary_file
                and text_entry is not None
                and text_entry.kind == "set"
            ):
                findings.append(
                    Finding(
                        code="GA023",
                        severity=RULE_CATALOG["GA023"].default_severity,
                        file_path=text_entry.file_path,
                        line_no=text_entry.line_no,
                        message=(
                            f"Binary file `{rel_posix}` resolves to forced `text` "
                            f"via pattern `{text_entry.pattern}` (risk of silent binary corruption)."
                        ),
                        hint=f"Add `{f'*{suffix}' if suffix else rel_posix} binary` after `{text_entry.pattern}` or switch to `* text=auto`.",
                    )
                )

            # GA024: Unix script resolving to eol=crlf
            if (
                "GA024" not in ignore_codes
                and is_unix_script
                and eol_entry is not None
                and eol_entry.kind == "value"
                and eol_entry.value == "crlf"
            ):
                findings.append(
                    Finding(
                        code="GA024",
                        severity=RULE_CATALOG["GA024"].default_severity,
                        file_path=eol_entry.file_path,
                        line_no=eol_entry.line_no,
                        message=(
                            f"Unix script `{rel_posix}` resolves to `eol=crlf` "
                            f"via pattern `{eol_entry.pattern}` (breaks Linux/macOS/CI execution)."
                        ),
                        hint="Add an explicit `eol=lf` rule for shell scripts (e.g., `*.sh text eol=lf`).",
                    )
                )

    return findings


def audit_files(
    parsed_files: Sequence[ParsedFile],
    repo_root: Optional[Path] = None,
    ignore_codes: Optional[Iterable[str]] = None,
) -> List[Finding]:
    """Run all static, security, and optional repo-aware rules."""
    ignored: Set[str] = {c.upper() for c in (ignore_codes or ())}
    all_findings: List[Finding] = []

    for pf in parsed_files:
        all_findings.extend(_audit_single_file(pf, ignored))

    if repo_root is not None and repo_root.is_dir():
        all_findings.extend(_audit_repo_files(repo_root, parsed_files, ignored))

    # Deterministic sort: file_path, line_no, code
    all_findings.sort(key=lambda f: (f.file_path, f.line_no, f.column, f.code))
    return all_findings
