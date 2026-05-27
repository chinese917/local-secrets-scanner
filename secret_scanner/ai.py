from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import Counter
from typing import Any


DEEPSEEK_API_URL = "https://api.deepseek.com/chat/completions"
DEFAULT_MODEL = "deepseek-v4-flash"
_runtime_api_key: str | None = None


def set_runtime_api_key(api_key: str) -> None:
    global _runtime_api_key
    _runtime_api_key = api_key


def has_api_key() -> bool:
    return bool(_runtime_api_key or os.getenv("DEEPSEEK_API_KEY"))


def build_remediation_payload(scan_payload: dict[str, Any]) -> dict[str, Any]:
    findings = scan_payload.get("findings", [])
    counts = Counter(finding.get("severity", "UNKNOWN") for finding in findings)
    safe_findings = [
        {
            "severity": finding.get("severity"),
            "title": finding.get("title"),
            "file_path": finding.get("file_path"),
            "line_number": finding.get("line_number"),
            "redacted": finding.get("redacted") or finding.get("secret"),
            "advice": finding.get("advice"),
        }
        for finding in findings[:80]
    ]

    return {
        "target": scan_payload.get("target", "local project"),
        "summary": {
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "total": len(findings),
            "truncated": len(findings) > len(safe_findings),
        },
        "findings": safe_findings,
    }


def generate_remediation(scan_payload: dict[str, Any]) -> str:
    api_key = _runtime_api_key or os.getenv("DEEPSEEK_API_KEY")
    if not api_key:
        raise RuntimeError("DEEPSEEK_API_KEY is not configured.")

    model = os.getenv("DEEPSEEK_MODEL", DEFAULT_MODEL)
    safe_payload = build_remediation_payload(scan_payload)
    request_body = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "你是一名资深 DevSecOps 安全工程师。请只基于用户提供的脱敏扫描结果生成中文修复方案。"
                    "不要要求用户提供真实密钥，不要复原或猜测密钥。输出要具体、可执行、按优先级组织。"
                ),
            },
            {
                "role": "user",
                "content": (
                    "下面是 Secrets-Scanner 的脱敏扫描结果。请生成完整风险处置方案，包含："
                    "1. 总体风险判断；2. 优先级排序；3. 每类风险的修复步骤；"
                    "4. 是否需要轮换密钥、清理 Git 历史、迁移到环境变量/CI Secrets；"
                    "5. 验证修复是否完成的检查清单。\n\n"
                    f"{json.dumps(safe_payload, ensure_ascii=False, indent=2)}"
                ),
            },
        ],
        "temperature": 0.2,
        "max_tokens": 1800,
    }

    request = urllib.request.Request(
        DEEPSEEK_API_URL,
        data=json.dumps(request_body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            data = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        message = exc.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"DeepSeek API request failed: HTTP {exc.code} {message}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"DeepSeek API request failed: {exc.reason}") from exc

    choices = data.get("choices", [])
    if not choices:
        raise RuntimeError("DeepSeek API returned no choices.")
    content = choices[0].get("message", {}).get("content")
    if not content:
        raise RuntimeError("DeepSeek API returned an empty response.")
    return content
