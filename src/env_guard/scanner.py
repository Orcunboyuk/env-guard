"""env-guard: Zero-dependency .env security scanner, drift detector & validator."""

from __future__ import annotations

import re
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

SECRET_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "high"),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b"), "high"),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "high"),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"), "high"),
    ("stripe_live_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b"), "high"),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"), "high"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "high"),
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "high"),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "medium"),
    ("url_with_credentials", re.compile(r"://[^/\s:@]+:[^/\s@]+@"), "medium"),
]

_PLACEHOLDER_RE = re.compile(
    r"^(?:change[_-]?me|your[_-]|example|placeholder|dummy|xxx+|\*+|<[^>]+>|\$\{[^}]+\}|)$",
    re.IGNORECASE,
)


@dataclass
class EnvEntry:
    key: str
    value: str
    line: int
    raw_value: str
    quoted: Optional[str] = None


@dataclass
class Finding:
    severity: str
    rule: str
    message: str
    file: str
    line: int
    key: Optional[str] = None
    redacted: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def redact_value(value: str) -> str:
    if not value:
        return "<empty>"
    if len(value) <= 6:
        return "*" * len(value)
    return f"{value[:2]}{'*' * min(12, len(value) - 4)}{value[-2:]}"


def parse_env_text(text: str) -> Tuple[List[EnvEntry], List[Tuple[int, str]]]:
    """Parse dotenv content into entries and syntax errors (line, message)."""
    entries: List[EnvEntry] = []
    errors: List[Tuple[int, str]] = []
    for idx, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            errors.append((idx, "Missing '=' assignment"))
            continue
        key, raw_val = line.split("=", 1)
        key = key.strip()
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", key):
            errors.append((idx, f"Invalid variable name: {key!r}"))
            continue
        val_stripped = raw_val.strip()
        quoted: Optional[str] = None
        if len(val_stripped) >= 2 and val_stripped[0] == val_stripped[-1] and val_stripped[0] in ("'", '"'):
            quoted = val_stripped[0]
            value = val_stripped[1:-1]
        elif val_stripped and val_stripped[0] in ("'", '"') and not val_stripped.endswith(val_stripped[0]):
            errors.append((idx, f"Unclosed quote for {key}"))
            value = val_stripped[1:]
        else:
            # Strip inline comments preceded by whitespace for unquoted values
            value = re.split(r"\s+#", val_stripped, maxsplit=1)[0].strip()
        entries.append(EnvEntry(key=key, value=value, line=idx, raw_value=raw_val, quoted=quoted))
    return entries, errors


def scan_env_file(path: Path) -> List[Finding]:
    """Scan a single .env file for syntax issues, duplicates, and leaked secrets."""
    text = path.read_text(encoding="utf-8", errors="replace")
    entries, syntax_errors = parse_env_text(text)
    findings: List[Finding] = []
    file_str = str(path)

    for line_no, msg in syntax_errors:
        findings.append(Finding(severity="warning", rule="syntax", message=msg, file=file_str, line=line_no))

    seen: Dict[str, int] = {}
    for entry in entries:
        if entry.key in seen:
            findings.append(
                Finding(
                    severity="warning",
                    rule="duplicate_key",
                    message=f"Duplicate key '{entry.key}' (first defined on line {seen[entry.key]})",
                    file=file_str,
                    line=entry.line,
                    key=entry.key,
                )
            )
        else:
            seen[entry.key] = entry.line

        if not _PLACEHOLDER_RE.match(entry.value):
            for rule_name, pattern, severity in SECRET_PATTERNS:
                if pattern.search(entry.value):
                    findings.append(
                        Finding(
                            severity=severity,
                            rule=f"secret:{rule_name}",
                            message=f"Potential secret ({rule_name}) detected in '{entry.key}'",
                            file=file_str,
                            line=entry.line,
                            key=entry.key,
                            redacted=redact_value(entry.value),
                        )
                    )
                    break

        if entry.quoted is None and (" " in entry.value) and entry.value:
            findings.append(
                Finding(
                    severity="info",
                    rule="unquoted_whitespace",
                    message=f"Value for '{entry.key}' contains spaces without quotes",
                    file=file_str,
                    line=entry.line,
                    key=entry.key,
                )
            )
    return findings


def diff_env_files(env_path: Path, example_path: Path) -> Dict[str, List[str]]:
    """Compare .env against .env.example to detect missing and extra keys."""
    env_entries, _ = parse_env_text(env_path.read_text(encoding="utf-8", errors="replace"))
    ex_entries, _ = parse_env_text(example_path.read_text(encoding="utf-8", errors="replace"))
    env_keys = {e.key for e in env_entries}
    ex_keys = {e.key for e in ex_entries}
    return {
        "missing_in_env": sorted(ex_keys - env_keys),
        "extra_in_env": sorted(env_keys - ex_keys),
        "empty_in_env": sorted(e.key for e in env_entries if not e.value and e.key in ex_keys),
    }


def findings_to_sarif(findings: Sequence[Finding]) -> Dict[str, object]:
    """Convert findings into SARIF 2.1.0 format for GitHub Code Scanning."""
    level_map = {"high": "error", "medium": "warning", "warning": "warning", "info": "note"}
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "env-guard", "version": "0.1.0"}},
                "results": results,
            }
        ],
    }
