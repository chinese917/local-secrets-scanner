from __future__ import annotations

import math
import re
from collections import Counter


TOKEN_RE = re.compile(r"[A-Za-z0-9_+/.-]{20,}")
SECRET_CONTEXT_RE = re.compile(
    r"(?i)\b(secret|token|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|credential|password|passwd|private[_-]?key)\b"
)


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def likely_high_entropy_tokens(line: str, threshold: float = 4.7) -> list[str]:
    if not SECRET_CONTEXT_RE.search(line):
        return []

    tokens: list[str] = []
    for match in TOKEN_RE.finditer(line):
        token = match.group(0).strip("'\"`,;")
        if len(token) < 32:
            continue
        if "=" in token:
            continue
        if "/" in token or "\\" in token:
            continue
        if "." in token:
            continue
        if token.lower() in line.lower().split("=")[0]:
            continue
        if token.startswith(("http://", "https://")):
            continue
        if shannon_entropy(token) >= threshold:
            tokens.append(token)
    return tokens
