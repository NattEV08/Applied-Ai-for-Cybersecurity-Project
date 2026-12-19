# Member 1 (Marcus) — SAST Progress Review Design & Test Evidence

This document provides the version-controlled **SAST User/Data Flow Diagram**, **SAST UI Wireframe specification**, and **updated 15-test validation matrix** for the IT2527 Progress Review.

---

## 1. SAST Workflow & Trust Boundary Diagram

```mermaid
flowchart LR
    subgraph B1["Boundary 1: Entry & Allowlist (App Layer)"]
        U["Analyst (Flask Dropdown / CLI)"] -->|"repo_id (e.g. REPO-POS-DEMO)"| V["resolve_authorized_repo()<br/>+ _validate_target_dir()<br/>SQLite lookup + os.path.realpath()"]
        V -->|"Unknown ID / .. traversal / -flag"| E1["Reject (ValueError)<br/>No subprocess started"]
    end

    subgraph B2["Boundary 2: Static Scanner (OS / System Layer)"]
        V -->|"Canonical authorized dir"| S1["PyCQA Bandit CLI<br/>shell=False, timeout=60s<br/>skips .git, venv, tests"]
        V -->|"Canonical authorized dir"| S2["Custom AST Rules (app/sast_rules.py)<br/>ast.parse() only -> CWE-798<br/>(API keys & Flask SECRET_KEY)"]
        S1 -->|"Exit >= 2 / Timeout / Bad JSON"| E2["RuntimeError<br/>Mark scan status = failed"]
    end

    subgraph B3["Boundary 3: Normalization & Storage (Data Layer)"]
        S1 -->|"Exit 0 or 1 + JSON results[]"| N["normalize_bandit()<br/>- Repo-relative POSIX paths<br/>- cve_id = None, cvss_score = None<br/>- min_severity / min_confidence<br/>- _sanitize_code_snippet()"]
        S2 -->|"CWE-798 records"| DB
        N -->|"scan_id, source='SAST',<br/>line_number, code_snippet"| DB[("SQLite (data/project.db)<br/>repositories / scans / findings<br/>Parameterized UPSERT + SHA-256")]
    end

    subgraph B4["Boundary 4: Local AI & Review (Loopback Only)"]
        DB -->|"Joined asset + finding"| R["Deterministic Risk Engine<br/>severity proxy; not CVSS"]
        R -->|"Untrusted JSON evidence<br/>+ sanitized snippet"| LLM["Local Ollama (Qwen3-8B)<br/>127.0.0.1:11434<br/>JSON schema validated"]
        R --> UI["Flask Dashboard (127.0.0.1:5000)<br/>Plain-text escaped UI<br/>Human Review Required"]
        LLM --> UI
    end
```

---

## 2. SAST UI Wireframe Specification (Member 1 Touchpoints)

Coordinates directly with Member 4 (Nathaniel)'s Flask dashboard (`http://127.0.0.1:5000`):

```text
+---------------------------------------------------------------------------------------------------+
|  http://127.0.0.1:5000/sast                                    [Loopback Only] [Ollama: Ready]    |
+---------------------------------------------------------------------------------------------------+
|  SAST Code Scanner — Northstar Retail                         Status: (o) Completed · Scan #2     |
|  [ Repo Dropdown: REPO-POS-DEMO (AST-POS) v ] [ Min Sev: ALL v ] [x] Custom CWE-798 [ Run Scan ]  |
|  (Callout 1: Sends allowlisted repo_id only — never accepts raw filesystem paths from browser)    |
+---------------------------------------------------------------------------------------------------+
|  Total SAST: 8  |  High Priority: 5  |  Medium Priority: 3  |  CWEs: 6  |  CVSS: N/A (CWE-only)   |
+------------------------------------------------------+--------------------------------------------+
|  NORMALIZED SAST FINDINGS (source = "SAST")          |  FINDING EVIDENCE & LOCAL AI DRAWER        |
|  Rule / CWE      | File & Line (Repo-Relative) | Pri |  CUSTOM-CWE798  [CWE-798]   [High 7.8]     |
|  ----------------|-----------------------------|-----|  fixtures/target-repo/app.py : line 8      |
|  B602 / CWE-78   | fixtures/target-repo/app:22 | 7.8 |                                            |
| >CUSTOM-CWE798   | fixtures/target-repo/app:8  | 7.8 |  Sanitized Code Snippet [UNTRUSTED DATA]:  |
|  B324 / CWE-327  | fixtures/target-repo/app:30 | 7.8 |  +--------------------------------------+  |
|  B608 / CWE-89   | fixtures/target-repo/app:16 | 6.3 |  | 8 PAYMENT_API_KEY = "sk-testonly..." |  |
|  B301 / CWE-502  | fixtures/target-repo/app:26 | 6.3 |  +--------------------------------------+  |
|  B105 / CWE-259  | fixtures/target-repo/app:4  | 4.8 |  CVE: None | CVSS: None | Basis: Proxy     |
|                                                      |                                            |
|  (Callout 3: Absolute host paths stripped before DB) |  Local Ollama Advice [Explain Finding]     |
|                                                      |  Plain-text remediation steps...           |
|                                                      |  [!] Human Review Required (No Auto-Fix)   |
+------------------------------------------------------+--------------------------------------------+
```

---

## 3. Hardening Test Vectors & Validation Matrix (`tests/test_pipeline.py` — 15/15 Passing)

| Control / Test Vector | Attack / Edge Case Tested | Expected Defensive Outcome | Automated Test |
|---|---|---|---|
| **Allowlist & `realpath()`** | Unknown `repo_id`, `../..` directory traversal, `-r` flag injection, file path | Rejected with `ValueError` before `subprocess.run()` | `test_run_bandit_rejects_invalid_targets_and_traversal`, `test_authorized_repo_lookup_and_scan_lifecycle` |
| **Safe Subprocess & Timeout** | Exit codes `0`, `1`, `2`, missing binary, corrupt JSON, `TimeoutExpired` (`60s`) | `0`/`1` succeed; `2`, timeout, corrupt JSON raise `RuntimeError`; skips `tests/` | `test_run_bandit_handles_missing_binary_exit_codes_and_timeout` |
| **CWE-Only Contract** | Bandit & custom AST findings | `cwe_id` preserved, `cve_id=None`, `cvss_score=None`, `source='SAST'` | `test_bandit_preserves_cwe_without_fabricating_cvss`, `test_bandit_missing_cwe_and_unknown_severity` |
| **AI Data Boundary** | Prompt injection in code comment (` ``` `, `<\|system\|>`, `[INST]`, `\x00`) | Delimiters redacted, control chars stripped, snippet length-capped | `test_bandit_code_snippet_sanitization_and_scan_id` |
| **Path Privacy** | Absolute Windows path (`C:\Users\...\app.py`) | Normalized to portable repo-relative POSIX path (`fixtures/target-repo/app.py:4`) | `test_bandit_path_normalization_strips_absolute_prefix` |
| **Custom AST `CWE-798`** | Hardcoded `API_KEY`, `app.secret_key`, `# nosec CWE-798`, `tests/` folder | Catches secrets statically via `ast.parse()`, honors `# nosec`, skips `tests/` | `test_custom_cwe798_ast_rules_detect_secrets_and_skip_tests` |
| **Scan History & Dedup** | Two scans (`scan_id=1`, `scan_id=2`) + repeated ingestion | Separate scan histories tracked; same-scan duplicates prevented via SHA-256 `UPSERT` | `test_authorized_repo_lookup_and_scan_lifecycle`, `test_fixture_database_ingestion` |
| **Live Precision & Dogfooding** | Live scan on `fixtures/target-repo` + self-scan on `app/` | 100% recall across all 6 CWEs (`CWE-78/89/259/327/502/798`), honors `# nosec B101`, **0 issues** on `app/` | `test_live_bandit_scan_precision_and_self_scan` |
