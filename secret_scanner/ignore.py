from __future__ import annotations

from pathlib import Path


DEFAULT_IGNORES = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "dist",
    "build",
    "target",
    "venv",
    ".venv",
    "env",
    ".mypy_cache",
}

BINARY_SUFFIXES = {
    ".7z",
    ".avi",
    ".bin",
    ".bmp",
    ".class",
    ".dll",
    ".exe",
    ".gif",
    ".ico",
    ".jar",
    ".jpg",
    ".jpeg",
    ".mov",
    ".mp3",
    ".mp4",
    ".pdf",
    ".png",
    ".pyc",
    ".so",
    ".wasm",
    ".webp",
    ".zip",
}


def should_skip_path(path: Path, extra_ignores: set[str] | None = None) -> bool:
    ignores = DEFAULT_IGNORES | (extra_ignores or set())
    return any(part in ignores for part in path.parts) or path.suffix.lower() in BINARY_SUFFIXES
