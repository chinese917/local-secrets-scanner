from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class ScanStats:
    scanned_files: int = 0
    skipped_paths: int = 0

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    file_path: str
    line_number: int
    secret: str
    redacted: str
    advice: str
    line_preview: str

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        payload["secret"] = self.redacted
        return payload
