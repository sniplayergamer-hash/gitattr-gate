# gitattr-gate

**Zero-dependency offline `.gitattributes` static auditor, `gitattributes(5)` precedence simulator, Git LFS / binary-corruption guard, SARIF 2.1.0 CI gate, and deterministic auto-fixer.**

Silent `.gitattributes` bugs break builds, corrupt binaries, ship CRLF shell scripts to Linux CI, and invalidate Git LFS pointers—and Git itself emits zero warnings for most of them (UTF-8 BOMs, CRLF inside `.gitattributes`, negated `!` patterns, trailing `/` directory globs, uppercase `eol=LF`, incomplete `filter=lfs` triplets, or a trailing `* text=auto` shadowing earlier `binary` rules). `gitattr-gate` catches 24 classes of `.gitattributes` bugs offline using only the Python standard library.

## Quick Start

Install directly from GitHub (Python 3.9+, zero third-party runtime dependencies):

```bash
pip install git+https://github.com/sniplayergamer-hash/gitattr-gate.git
```

Or run without installing from a cloned checkout:

```bash
PYTHONPATH=src python3 -m gitattr_gate --help
```

## Real Example (Verified Output)

Given a `.gitattributes` containing a UTF-8 BOM, CRLF line endings, uppercase `eol=LF`, an incomplete Git LFS rule, a trailing-slash directory pattern, a Linguist typo, and a catch-all `* text=auto` placed at the bottom:

```text
*.png binary
*.sh text eol=LF
*.psd filter=lfs
docs/ linguist-vendor
* text=auto
```

### 1. Audit (`gitattr-gate audit`)

```bash
gitattr-gate audit .gitattributes
```

```text
.gitattributes:1:1: [ERROR] GA001 File starts with a UTF-8 BOM (EF BB BF), which corrupts the first pattern in Git.
  hint: Strip the UTF-8 BOM and save as plain UTF-8 (or run `gitattr-gate fix`).
.gitattributes:1:1: [ERROR] GA002 File uses CRLF (\r\n) line endings, which can corrupt trailing attributes on Unix.
  hint: Convert .gitattributes itself to LF line endings (or run `gitattr-gate fix`).
.gitattributes:2:1: [ERROR] GA013 Invalid `eol=LF` value; Git only recognizes lowercase `lf` or `crlf`.
  hint: Change to `eol=lf` (or run `gitattr-gate fix`).
.gitattributes:3:1: [ERROR] GA017 Incomplete Git LFS rule for `*.psd`: missing diff=lfs, merge=lfs, -text.
  hint: Add `diff=lfs merge=lfs -text` to complete the Git LFS attribute set (or run `gitattr-gate fix`).
.gitattributes:4:1: [ERROR] GA007 Directory pattern `docs/` ending with `/` never matches files in Git.
  hint: Use `docs/**` to match all files inside the directory.
.gitattributes:4:1: [WARNING] GA015 Attribute `linguist-vendor` looks like a typo for `linguist-vendored`.
  hint: Rename `linguist-vendor` to `linguist-vendored` (or run `gitattr-gate fix`).
.gitattributes:5:1: [ERROR] GA019 Catch-all `*` overrides earlier specific rule(s): `*.png` (line 1, attr `text`) (last-match-wins).
  hint: Move the catch-all `*` default rule to the top of `.gitattributes` before specific overrides.

Summary: 6 error(s), 1 warning(s), 0 info(s) across 1 file(s).
```

### 2. Offline Precedence Simulator (`gitattr-gate explain`)

Simulate `gitattributes(5)` last-match-wins resolution across root and nested `.gitattributes` files without invoking `git`:

```bash
gitattr-gate explain assets/logo.png -f .gitattributes
```

```text
Path: assets/logo.png
Effective attributes:
  - binary: set (.gitattributes:1 `*.png`)
  - diff: unset (.gitattributes:1 `*.png` via macro `binary`)
  - merge: unset (.gitattributes:1 `*.png` via macro `binary`)
  - text: value=auto (.gitattributes:5 `*`)

Overridden rules (last-match-wins):
  - text: `*.png` (.gitattributes:1, unset) -> overridden by `*` (.gitattributes:5, value=auto)
```

### 3. Deterministic Auto-Fixer (`gitattr-gate fix`)

Preview safe, comment-preserving mechanical fixes as a unified diff before applying with `--in-place`:

```bash
gitattr-gate fix .gitattributes --dry-run --diff
```

```diff
.gitattributes: would fix (5 change(s))
  - Stripped UTF-8 BOM
  - Normalized CRLF line endings to LF
  - L2: normalized `eol=LF` to `eol=lf`
  - L3: completed Git LFS attributes (diff=lfs, merge=lfs, -text)
  - L4: fixed typo `linguist-vendor` -> `linguist-vendored`
--- a/.gitattributes
+++ b/.gitattributes
@@ -1,5 +1,5 @@
 *.png binary
-*.sh text eol=LF
-*.psd filter=lfs
-docs/ linguist-vendor
+*.sh text eol=lf
+*.psd filter=lfs diff=lfs merge=lfs -text
+docs/ linguist-vendored
 * text=auto
```

## CLI Reference

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `gitattr-gate audit [PATHS...]` | Audit `.gitattributes` files or an entire repo | `--repo <dir>`, `--format text\|json\|sarif\|github`, `--strict`, `--ignore GA004,GA022`, `--output <file>` |
| `gitattr-gate explain <PATH>` | Simulate effective attributes and override trace | `--repo <dir>`, `-f <file>`, `--format text\|json` |
| `gitattr-gate fix [PATHS...]` | Deterministically fix mechanical hygiene/LFS/typo issues | `--dry-run`, `--diff`, `-i` / `--in-place`, `--check` |

Exit codes: `0` clean / passed, `1` audit findings at or above failure threshold (or `--check` needs fixes), `2` CLI usage, missing path, or I/O error.

## GitHub Action (Composite, Zero Install)

Run `gitattr-gate` directly in CI with inline PR annotations or SARIF 2.1.0 upload to GitHub Code Scanning:

```yaml
- uses: actions/checkout@v4
- uses: sniplayergamer-hash/gitattr-gate@main
  with:
    repo: "."
    format: "github"
    strict: "false"
```

For SARIF 2.1.0 upload:

```yaml
- uses: sniplayergamer-hash/gitattr-gate@main
  with:
    repo: "."
    format: "sarif"
    output: "gitattr-gate.sarif"
```

## Audit Rules (`GA001`–`GA024`)

| Code | Severity | Category | What It Catches |
| --- | --- | --- | --- |
| `GA001` | error | Hygiene | UTF-8 BOM (`EF BB BF`) corrupting the first pattern |
| `GA002` | error | Hygiene | CRLF (`\r\n`) or bare CR (`\r`) inside `.gitattributes` |
| `GA003` | error | Hygiene | Invalid UTF-8 byte sequence |
| `GA004` | info | Hygiene | Missing trailing newline at EOF |
| `GA005` | warning | Hygiene | Trailing whitespace on rule lines |
| `GA006` | error | Syntax | Negated `!pattern` (forbidden by `gitattributes(5)`) |
| `GA007` | error | Syntax | Directory pattern ending in `/` (silent no-op in Git) |
| `GA008` | error | Syntax | Unclosed double-quoted pattern |
| `GA009` | error | Syntax | Pattern with zero attributes assigned |
| `GA010` | error | Syntax | Invalid attribute token syntax |
| `GA011` | error | Syntax | `[attr]` macro defined in a nested subdirectory `.gitattributes` |
| `GA012` | warning | Values | Deprecated `crlf` / `-crlf` attribute |
| `GA013` | error | Values | Invalid `eol=` value (e.g. `eol=LF`, `eol=CRLF`, bare `eol`) |
| `GA014` | error | Values | Boolean Git attribute set with `=true`/`=false` instead of `attr`/`-attr` |
| `GA015` | warning | Values | Common typos (`export_ignore`, `linguist-vendor`, `working_tree_encoding`, etc.) |
| `GA016` | warning | Logic | Contradictory attributes on the same line (`binary text`, `-text eol=lf`, `filter=lfs text`) |
| `GA017` | error | LFS | Incomplete Git LFS rule missing `diff=lfs`, `merge=lfs`, or `-text` |
| `GA018` | warning | Binary | Forced catch-all `* text` with zero `binary`/`-text` exclusions |
| `GA019` | error | Precedence | Catch-all `*` placed after specific rules (last-match-wins shadowing) |
| `GA020` | warning | Precedence | Exact duplicate pattern redefining the same attribute in the same file |
| `GA021` | error | Security | Hidden Unicode / Trojan Source bidi override control characters |
| `GA022` | warning | Security | Custom external `filter=`, `diff=`, or `merge=` driver requiring `.git/config` review |
| `GA023` | error | Repo (`--repo`) | Binary file (known extension or null-byte probe) resolving to forced `text` |
| `GA024` | warning | Repo (`--repo`) | Unix shell/hook script (`.sh`, `.husky/*`, `gradlew`, `mvnw`) resolving to `eol=crlf` |

## Honest Comparison with Existing Tools

| Capability | `gitattr-gate` | `git check-attr` (built-in Git) | `gitattributes/gitattributes` templates | `git lfs track` |
| --- | --- | --- | --- | --- |
| Static linting of `.gitattributes` bugs (`GA001`–`GA022`) | Yes (24 rules) | No | No (static starter templates only) | No |
| Offline `explain` with full override trace & macro expansion | Yes (no `git` binary needed) | Partial (final value only, requires `git` repo) | No | No |
| Repo-wide binary corruption & Unix script CRLF verification | Yes (`--repo`) | Manual per-file scripting | No | LFS patterns only |
| Deterministic comment-preserving auto-fix (`--diff`, `--in-place`) | Yes | No | No | Appends LFS lines only |
| SARIF 2.1.0 & GitHub Actions annotations | Yes | No | No | No |
| Runtime dependencies | 0 (Python 3.9+ stdlib) | Git binary | None | Git + Git LFS binary |

## When to Use / When NOT to Use

**Use `gitattr-gate` when:**
- You maintain cross-platform (Windows + macOS + Linux) repositories, monorepos with nested `.gitattributes`, or Git LFS repositories.
- You want a zero-dependency CI gate (with SARIF 2.1.0 or PR annotations) that catches silent `.gitattributes` mistakes before they land on `main`.
- You need to debug why a specific file got unexpected line endings or diff behavior using `gitattr-gate explain`.

**Do NOT use `gitattr-gate` when:**
- You need to rewrite Git history or renormalize already-committed files in your Git index (use `git add --renormalize .` after fixing `.gitattributes`).
- You want to audit `.gitignore` files (out of scope — `gitattr-gate` focuses strictly on `gitattributes(5)`).
- You need to verify GitHub Linguist language statistics remotely (GitHub runs its own Ruby Linguist engine server-side).

## Security & Reliability Design

- **Zero runtime dependencies:** Pure Python 3.9+ standard library (`src/gitattr_gate/`).
- **Symlink & traversal safe:** Repository discovery and `--repo` scanning use `os.walk(..., followlinks=False)` with in-place pruning of `.git`/`node_modules`/`.venv` and refuse symlink escapes or in-place symlink overwrites.
- **Resource & ReDoS safe:** Enforces a 5 MiB default file size guard, collapses consecutive `**`/`*` globs, caches compiled regexes with `lru_cache(4096)`, and safely handles malformed character classes like `[z-a]`.
- **Non-destructive auto-fix:** Refuses to auto-fix files with invalid UTF-8 bytes rather than silently replacing bytes with `U+FFFD`, preserves original file permissions (`os.chmod`), and writes atomically via `tempfile` + `os.replace`.

## License

MIT License — see [LICENSE](LICENSE).
