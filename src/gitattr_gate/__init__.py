"""gitattr-gate: Offline .gitattributes static auditor, simulator, and auto-fixer."""

from __future__ import annotations

__version__ = "0.1.0"

from gitattr_gate.fixer import FixResult, fix_bytes, fix_file
from gitattr_gate.matcher import ExplainResult, TraceEntry, explain_path, match_path
from gitattr_gate.parser import AttrToken, ParsedFile, ParsedRule, parse_bytes, parse_file
from gitattr_gate.rules import RULE_CATALOG, Finding, RuleMeta, audit_files

__all__ = [
    "__version__",
    "AttrToken",
    "ExplainResult",
    "Finding",
    "FixResult",
    "ParsedFile",
    "ParsedRule",
    "RULE_CATALOG",
    "RuleMeta",
    "TraceEntry",
    "audit_files",
    "explain_path",
    "fix_bytes",
    "fix_file",
    "match_path",
    "parse_bytes",
    "parse_file",
]
