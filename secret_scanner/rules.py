from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    advice: str
    secret_group: int = 0


RULES: tuple[Rule, ...] = (
    Rule(
        "aws-access-key",
        "AWS access key",
        "HIGH",
        re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b"),
        "Rotate the AWS key, remove it from source history, and move it to a secret manager.",
    ),
    Rule(
        "github-token",
        "GitHub token",
        "HIGH",
        re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255})\b"),
        "Revoke the token in GitHub settings and store future tokens in CI secrets.",
    ),
    Rule(
        "openai-api-key",
        "OpenAI API key",
        "HIGH",
        re.compile(r"\b(sk-[A-Za-z0-9_-]{20,})\b"),
        "Revoke the API key, create a new one, and load it from environment variables.",
    ),
    Rule(
        "google-api-key",
        "Google API key",
        "HIGH",
        re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"),
        "Restrict and rotate the key in Google Cloud Console.",
    ),
    Rule(
        "slack-token",
        "Slack token",
        "HIGH",
        re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"),
        "Revoke the Slack token and replace it with a workspace secret.",
    ),
    Rule(
        "private-key",
        "Private key material",
        "CRITICAL",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Treat this key as compromised, rotate it, and purge it from repository history.",
    ),
    Rule(
        "jwt-token",
        "JWT token",
        "MEDIUM",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b"),
        "Avoid committing JWTs. Check whether the token is still valid and revoke it if needed.",
    ),
    Rule(
        "password-assignment",
        "Hardcoded password or secret assignment",
        "MEDIUM",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password)\b\s*[:=]\s*['\"]?([^'\"\s#]{8,})",
        ),
        "Move this value to environment variables or a managed secret store.",
        secret_group=2,
    ),
)


DEFAULT_ADVICE = "Review this value. If it is a real secret, rotate it and remove it from source control."
