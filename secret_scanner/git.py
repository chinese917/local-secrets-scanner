from __future__ import annotations

import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator


def looks_like_git_url(value: str) -> bool:
    return value.startswith(("https://github.com/", "http://github.com/", "git@github.com:")) or value.endswith(".git")


@contextmanager
def cloned_repository(url: str) -> Iterator[Path]:
    temp_dir = Path(tempfile.mkdtemp(prefix="secret-scan-"))
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", url, str(temp_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        yield temp_dir
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
