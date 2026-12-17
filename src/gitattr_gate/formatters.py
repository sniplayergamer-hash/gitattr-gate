"""Output formatters: text, JSON, SARIF 2.1.0, GitHub annotations, and explain."""

from __future__ import annotations

import json
from urllib.parse import quote
from typing import Any, Dict, List, Sequence

from gitattr_gate import __version__
from gitattr_gate.matcher import ExplainResult
from gitattr_gate.rules import RULE_CATALOG, Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(severity: str) -> str:
    if severity == "error":
        return "error"
    if severity == "warning":
        return "warning"
    return "note"


def _escape_gh_property(val: str) -> str:
    """Escape property values in GitHub Actions workflow commands."""
    return (
        val.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _escape_gh_data(val: str) -> str:
    """Escape message body in GitHub Actions workflow commands."""
    return val.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_text(findings: Sequence[Finding], files_scanned: int = 1) -> str:
    """Render findings as clean human-readable terminal text."""
    if not findings:
        noun = "file" if files_scanned == 1 else "files"
        return f"gitattr-gate: OK (0 findings across {files_scanned} {noun})"

    lines: List[str] = []
    errors = sum(1 for f in findings if f.severity == "error")
    warnings = sum(1 for f in findings if f.severity == "warning")
    infos = sum(1 for f in findings if f.severity == "info")

    for f in findings:
        sev = f.severity.upper()
        lines.append(
            f"{f.file_path}:{f.line_no}:{f.column}: [{sev}] {f.code} {f.message}"
        )
        if f.hint:
            lines.append(f"  hint: {f.hint}")

    lines.append("")
    lines.append(
        f"Summary: {errors} error(s), {warnings} warning(s), {infos} info(s) "
        f"across {files_scanned} file(s)."
    )
    return "\n".join(lines)


def format_json(findings: Sequence[Finding], files_scanned: int = 1) -> str:
    """Render findings as deterministic JSON."""
    payload: Dict[str, Any] = {
        "schema_version": 1,
        "tool": "gitattr-gate",
        "version": __version__,
        "summary": {
            "files_scanned": files_scanned,
            "total": len(findings),
            "errors": sum(1 for f in findings if f.severity == "error"),
            "warnings": sum(1 for f in findings if f.severity == "warning"),
            "infos": sum(1 for f in findings if f.severity == "info"),
        },
        "findings": [
            {
                "code": f.code,
                "severity": f.severity,
                "file": f.file_path,
                "line": f.line_no,
                "column": f.column,
                "message": f.message,
                "hint": f.hint,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_sarif(findings: Sequence[Finding]) -> str:
    """Render findings as SARIF 2.1.0 for GitHub Code Scanning."""
    rules_list = [
        {
            "id": meta.code,
            "name": meta.name,
            "shortDescription": {"text": meta.summary},
            "defaultConfiguration": {"level": _sarif_level(meta.default_severity)},
        }
        for _, meta in sorted(RULE_CATALOG.items())
    ]

    results_list = []
    for f in findings:
        uri = quote(f.file_path.replace("\\", "/"), safe="/:._-~")
        msg_text = f.message if not f.hint else f"{f.message} Hint: {f.hint}"
        results_list.append(
            {
                "ruleId": f.code,
                "level": _sarif_level(f.severity),
                "message": {"text": msg_text},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": max(1, f.line_no),
                                "startColumn": max(1, f.column),
                            },
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gitattr-gate",
                        "version": __version__,
                        "informationUri": "https://github.com/sniplayergamer-hash/gitattr-gate",
                        "rules": rules_list,
                    }
                },
                "results": results_list,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def format_github(findings: Sequence[Finding]) -> str:
    """Render findings as GitHub Actions workflow annotations."""
    lines: List[str] = []
    for f in findings:
        cmd = "error" if f.severity == "error" else "warning" if f.severity == "warning" else "notice"
        file_prop = _escape_gh_property(f.file_path.replace("\\", "/"))
        title_prop = _escape_gh_property(f"gitattr-gate {f.code}")
        body = f.message if not f.hint else f"{f.message} ({f.hint})"
        lines.append(
            f"::{cmd} file={file_prop},line={f.line_no},col={f.column},title={title_prop}::{_escape_gh_data(body)}"
        )
    return "\n".join(lines)


def _format_attr_state(kind: str, value: str | None) -> str:
    if kind == "set":
        return "set"
    if kind == "unset":
        return "unset"
    if kind == "unspecified":
        return "unspecified"
    return f"value={value}"


def format_explain_text(result: ExplainResult) -> str:
    """Render step-by-step explain output for a file path."""
    lines: List[str] = [f"Path: {result.target_path}"]

    if not result.effective:
        lines.append("Effective attributes: (none)")
    else:
        lines.append("Effective attributes:")
        for attr_name in sorted(result.effective):
            entry = result.effective[attr_name]
            state = _format_attr_state(entry.kind, entry.value)
            macro_note = f" via macro `{entry.via_macro}`" if entry.via_macro else ""
            lines.append(
                f"  - {attr_name}: {state} "
                f"({entry.file_path}:{entry.line_no} `{entry.pattern}`{macro_note})"
            )

    if result.overrides:
        lines.append("")
        lines.append("Overridden rules (last-match-wins):")
        for prev, curr in result.overrides:
            prev_state = _format_attr_state(prev.kind, prev.value)
            curr_state = _format_attr_state(curr.kind, curr.value)
            lines.append(
                f"  - {curr.attr_name}: `{prev.pattern}` ({prev.file_path}:{prev.line_no}, {prev_state}) "
                f"-> overridden by `{curr.pattern}` ({curr.file_path}:{curr.line_no}, {curr_state})"
            )

    return "\n".join(lines)


def format_explain_json(result: ExplainResult) -> str:
    """Render explain simulation result as JSON."""
    payload = {
        "schema_version": 1,
        "path": result.target_path,
        "effective": {
            name: {
                "kind": entry.kind,
                "value": entry.value,
                "file": entry.file_path,
                "line": entry.line_no,
                "pattern": entry.pattern,
                "via_macro": entry.via_macro,
            }
            for name, entry in sorted(result.effective.items())
        },
        "overrides": [
            {
                "attribute": curr.attr_name,
                "previous": {
                    "kind": prev.kind,
                    "value": prev.value,
                    "file": prev.file_path,
                    "line": prev.line_no,
                    "pattern": prev.pattern,
                },
                "winner": {
                    "kind": curr.kind,
                    "value": curr.value,
                    "file": curr.file_path,
                    "line": curr.line_no,
                    "pattern": curr.pattern,
                },
            }
            for prev, curr in result.overrides
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
