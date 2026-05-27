from __future__ import annotations

from pathlib import Path

from .entropy import likely_high_entropy_tokens
from .ignore import should_skip_path
from .models import Finding, ScanStats
from .rules import DEFAULT_ADVICE, RULES


PLACEHOLDER_VALUES = {
    "secret",
    "redacted",
    "token",
    "password",
    "passwd",
    "example",
    "changeme",
    "change_me",
    "your_secret",
    "your_token",
    "your_password",
    "placeholder",
    "undefined",
    "null",
    "none",
    "true",
    "false",
    "finding.redacted",
    "match.group",
}

CODE_VALUE_PREFIXES = (
    "$",
    "%",
    "process.",
    "os.",
    "env.",
    "settings.",
    "config.",
    "self.",
    "this.",
    "item.",
    "rule.",
    "match.",
    "finding.",
    "args.",
    "kwargs.",
)


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * min(16, len(secret) - 8)}{secret[-4:]}"


def scan_line(line: str, file_path: str, line_number: int) -> list[Finding]:
    findings: list[Finding] = []
    stripped = line.strip()

    for rule in RULES:
        for match in rule.pattern.finditer(line):
            secret = match.group(rule.secret_group)
            normalized = secret.strip("'\"`,;").lower()
            if rule.rule_id == "password-assignment" and (
                normalized in PLACEHOLDER_VALUES
                or any(character in secret for character in "{}()[]")
                or normalized.startswith(CODE_VALUE_PREFIXES)
                or (normalized.isalpha() and len(normalized) < 14)
                or normalized.isdigit()
            ):
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    file_path=file_path,
                    line_number=line_number,
                    secret=secret,
                    redacted=redact(secret),
                    advice=rule.advice,
                    line_preview=stripped.replace(secret, redact(secret)),
                )
            )

    for token in likely_high_entropy_tokens(line):
        if any(token == finding.secret for finding in findings):
            continue
        findings.append(
            Finding(
                rule_id="high-entropy-token",
                title="High entropy token",
                severity="LOW",
                file_path=file_path,
                line_number=line_number,
                secret=token,
                redacted=redact(token),
                advice=DEFAULT_ADVICE,
                line_preview=stripped.replace(token, redact(token)),
            )
        )

    return findings


def scan_file(path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for line_number, line in enumerate(handle, start=1):
                relative = str(path.relative_to(root))
                findings.extend(scan_line(line, relative, line_number))
    except OSError:
        return findings
    return findings


def scan_directory(root: Path, extra_ignores: set[str] | None = None) -> list[Finding]:
    findings, _ = scan_directory_with_stats(root, extra_ignores)
    return findings


def scan_directory_with_stats(root: Path, extra_ignores: set[str] | None = None) -> tuple[list[Finding], ScanStats]:
    root = root.resolve()
    findings: list[Finding] = []
    scanned_files = 0
    skipped_paths = 0
    for path in root.rglob("*"):
        relative = path.relative_to(root)
        if should_skip_path(relative, extra_ignores):
            skipped_paths += 1
            continue
        if path.is_file():
            scanned_files += 1
            findings.extend(scan_file(path, root))
    return findings, ScanStats(scanned_files=scanned_files, skipped_paths=skipped_paths)
