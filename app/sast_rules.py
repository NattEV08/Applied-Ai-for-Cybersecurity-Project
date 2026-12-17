"""Custom static AST SAST rules (CWE-798: hardcoded API keys & Flask secrets).

Parses target Python source files via ast.parse() only; never imports or executes target code.
"""
import ast
import os
import re
from pathlib import Path

from app.normalize import _clean_bandit_file_path, _sanitize_code_snippet
from app.scans import DEFAULT_BANDIT_EXCLUDES, _validate_target_dir

_CREDENTIAL_VAR_RE = re.compile(
    r'(^|_)(API_KEY|SECRET_KEY|FLASK_SECRET|ACCESS_TOKEN|AUTH_TOKEN|CLIENT_SECRET|PRIVATE_KEY|APP_SECRET)$',
    re.IGNORECASE,
)
_KNOWN_TOKEN_RE = re.compile(
    r'^(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})$'
)
_FLASK_SECRET_ATTRS = frozenset({'secret_key'})
_FLASK_SECRET_KEYS = frozenset({'SECRET_KEY', 'JWT_SECRET_KEY', 'API_KEY'})
_NOSEC_RE = re.compile(r'#\s*nosec\b(.*)', re.IGNORECASE)
_CWE798_DOC_URL = 'https://cwe.mitre.org/data/definitions/798.html'


def _is_nosec_suppressed(line_text, rule_id='CUSTOM-CWE798'):
    match = _NOSEC_RE.search(line_text or '')
    if not match:
        return False
    tail = match.group(1).strip()
    if not tail:
        return True
    tokens = {tok.strip(',:;').upper() for tok in tail.split()}
    return rule_id.upper() in tokens or 'CWE-798' in tokens


def _extract_snippet(lines, line_number):
    start = max(0, line_number - 2)
    end = min(len(lines), line_number + 1)
    raw = '\n'.join(f'{idx + 1} {lines[idx]}' for idx in range(start, end))
    return _sanitize_code_snippet(raw)


def _is_hardcoded_string(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value.strip()) >= 8


def _target_credential_label(target):
    if isinstance(target, ast.Name):
        if _CREDENTIAL_VAR_RE.search(target.id):
            return f"Hardcoded credential assigned to '{target.id}'"
    elif isinstance(target, ast.Attribute):
        if target.attr.lower() in _FLASK_SECRET_ATTRS or _CREDENTIAL_VAR_RE.search(target.attr):
            return f"Hardcoded Flask/application secret assigned to '.{target.attr}'"
    elif isinstance(target, ast.Subscript):
        sub = target.slice
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if sub.value.upper() in _FLASK_SECRET_KEYS or _CREDENTIAL_VAR_RE.search(sub.value):
                return f"Hardcoded secret stored in config key '{sub.value}'"
    return None


def _scan_python_file(py_file, asset_id, scan_id=None):
    try:
        source_text = py_file.read_text(encoding='utf8', errors='replace')
    except OSError:
        return []
    try:
        tree = ast.parse(source_text, filename=str(py_file))
    except SyntaxError:
        return []

    lines = source_text.splitlines()
    findings = []
    seen_lines = set()

    def record_finding(line_no, message):
        if line_no in seen_lines:
            return
        line_text = lines[line_no - 1] if 1 <= line_no <= len(lines) else ''
        if _is_nosec_suppressed(line_text):
            return
        seen_lines.add(line_no)
        findings.append({
            'scan_id': scan_id,
            'scanner': 'SAST-Bandit',
            'source': 'SAST',
            'asset_id': asset_id,
            'finding_id': 'CUSTOM-CWE798',
            'severity': 'HIGH',
            'cve_id': None,
            'cwe_id': 'CWE-798',
            'cvss_score': None,
            'package': None,
            'installed_version': None,
            'fixed_version': None,
            'file_path': _clean_bandit_file_path(str(py_file), line_no),
            'line_number': line_no,
            'code_snippet': _extract_snippet(lines, line_no),
            'description': f'{message}. Load secrets from environment variables instead.',
            'reference_url': _CWE798_DOC_URL,
        })

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_hardcoded_string(node.value):
            val = node.value.value.strip()
            matched_msg = None
            for target in node.targets:
                matched_msg = _target_credential_label(target)
                if matched_msg:
                    break
            if not matched_msg and _KNOWN_TOKEN_RE.match(val):
                matched_msg = 'Hardcoded API key or cloud access token literal detected'
            if matched_msg:
                record_finding(node.lineno, matched_msg)
        elif isinstance(node, ast.AnnAssign) and _is_hardcoded_string(node.value):
            val = node.value.value.strip()
            matched_msg = _target_credential_label(node.target)
            if not matched_msg and _KNOWN_TOKEN_RE.match(val):
                matched_msg = 'Hardcoded API key or cloud access token literal detected'
            if matched_msg:
                record_finding(node.lineno, matched_msg)
    return findings


def run_custom_sast_rules(target, asset_id, exclude_dirs=DEFAULT_BANDIT_EXCLUDES, scan_id=None, allowed_root=None):
    """Run static AST custom CWE-798 checks across Python files under target."""
    root = _validate_target_dir(target, allowed_root=allowed_root)
    excluded = {d.lower() for d in (exclude_dirs or ())}
    records = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in excluded]
        for fname in sorted(filenames):
            if fname.endswith('.py'):
                records.extend(_scan_python_file(Path(dirpath) / fname, asset_id, scan_id=scan_id))
    return records
