from __future__ import annotations

import json
import os
import platform
import subprocess
import threading
import time
import uuid
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .ai import generate_remediation, has_api_key, set_runtime_api_key
from .ignore import should_skip_path
from .scanner import scan_file


class SecretsScannerHandler(SimpleHTTPRequestHandler):
    terminal_dir = Path.cwd()
    current_target_dir: Path | None = None
    extra_ignores: set[str] = set()
    scan_jobs: dict[str, dict[str, object]] = {}

    def _send_json(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path == "/api/ai-status":
            self._send_json(200, {"ok": True, "configured": has_api_key()})
            return

        if self.path == "/api/set-ai-key":
            self._set_ai_key()
            return

        if self.path == "/api/configure-ai":
            self._open_ai_config_prompt()
            return

        if self.path == "/api/open-terminal":
            self._open_terminal(prompt_for_ai=not has_api_key())
            return

        if self.path == "/api/rescan-current":
            self._start_rescan_current()
            return

        if self.path == "/api/rescan-status":
            self._rescan_status()
            return

        if self.path != "/api/ai-remediation":
            self._send_json(404, {"ok": False, "error": "Not found."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_length)
            payload = json.loads(body.decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            self._send_json(400, {"ok": False, "error": "Invalid JSON payload."})
            return

        try:
            remediation = generate_remediation(payload)
        except RuntimeError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return

        self._send_json(200, {"ok": True, "remediation": remediation})

    def _start_rescan_current(self) -> None:
        target = self.current_target_dir
        if not target or not target.exists() or not target.is_dir():
            self._send_json(400, {"ok": False, "error": "Current target is not a local directory."})
            return

        job_id = uuid.uuid4().hex
        self.scan_jobs[job_id] = {
            "ok": True,
            "done": False,
            "progress": 0,
            "processed": 0,
            "total": 0,
            "skipped": 0,
            "findings": [],
            "target": str(target),
            "started_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
        thread = threading.Thread(target=self._run_rescan_job, args=(job_id, target, set(self.extra_ignores)), daemon=True)
        thread.start()
        self._send_json(200, {"ok": True, "job_id": job_id})

    def _run_rescan_job(self, job_id: str, target: Path, extra_ignores: set[str]) -> None:
        job = self.scan_jobs[job_id]
        try:
            paths = list(target.rglob("*"))
            total = max(1, len(paths))
            job["total"] = len(paths)
            findings = []
            skipped = 0
            scanned_files = 0

            for index, path in enumerate(paths, start=1):
                relative = path.relative_to(target)
                if should_skip_path(relative, extra_ignores):
                    skipped += 1
                elif path.is_file():
                    scanned_files += 1
                    findings.extend(scan_file(path, target))

                if index % 25 == 0 or index == len(paths):
                    job["processed"] = index
                    job["skipped"] = skipped
                    job["progress"] = int(index / total * 100)

            job["findings"] = [finding.to_dict() for finding in findings]
            job["scanned_files"] = scanned_files
            job["skipped"] = skipped
            job["progress"] = 100
            job["done"] = True
            job["finished_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
        except Exception as exc:  # pragma: no cover - defensive server boundary
            job["ok"] = False
            job["done"] = True
            job["error"] = str(exc)

    def _rescan_status(self) -> None:
        payload = self._read_json_body()
        if not payload:
            self._send_json(400, {"ok": False, "error": "Invalid JSON payload."})
            return
        job_id = str(payload.get("job_id", ""))
        job = self.scan_jobs.get(job_id)
        if not job:
            self._send_json(404, {"ok": False, "error": "Scan job not found."})
            return
        self._send_json(200, job)

    def _read_json_body(self) -> dict[str, object] | None:
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(content_length)
            return json.loads(body.decode("utf-8"))
        except (ValueError, json.JSONDecodeError):
            return None

    def _set_ai_key(self) -> None:
        payload = self._read_json_body()
        if not payload:
            self._send_json(400, {"ok": False, "error": "Invalid JSON payload."})
            return

        api_key = str(payload.get("api_key", "")).strip()
        if not api_key:
            self._send_json(400, {"ok": False, "error": "Missing api_key."})
            return

        set_runtime_api_key(api_key)
        self._send_json(200, {"ok": True, "configured": True})

    def _open_ai_config_prompt(self) -> None:
        self._open_terminal(prompt_for_ai=True)

    def _open_terminal(self, prompt_for_ai: bool = False) -> None:
        target = self.terminal_dir.resolve()
        callback_port = self.server.server_address[1]
        try:
            if platform.system() == "Windows":
                escaped_target = str(target).replace("'", "''")
                if prompt_for_ai:
                    command = (
                        f"Set-Location -LiteralPath '{escaped_target}'; "
                        "$answer = Read-Host 'Use DeepSeek API to assist remediation analysis? [y/N]'; "
                        "if ($answer -match '^(y|yes)$') { "
                        "$secure = Read-Host 'Enter DeepSeek API key (hidden, used only for this running local service)' -AsSecureString; "
                        "$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure); "
                        "try { "
                        "$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr); "
                        "$body = @{ api_key = $key } | ConvertTo-Json; "
                        f"Invoke-RestMethod -Uri 'http://127.0.0.1:{callback_port}/api/set-ai-key' -Method POST -ContentType 'application/json' -Body $body | Out-Null; "
                        "Write-Host 'DeepSeek API key loaded into the running local service only.' -ForegroundColor Green "
                        "} finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) } "
                        "} else { Write-Host 'DeepSeek API assistance skipped.' -ForegroundColor Yellow }"
                    )
                else:
                    command = f"Set-Location -LiteralPath '{escaped_target}'"
                subprocess.Popen(
                    ["powershell.exe", "-NoExit", "-Command", command],
                    creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0),
                )
            else:
                subprocess.Popen(["sh", "-c", f'cd "{target}" && exec ${os.environ.get("SHELL", "/bin/sh")}'])
        except OSError as exc:
            self._send_json(500, {"ok": False, "error": str(exc)})
            return
        self._send_json(200, {"ok": True, "path": str(target)})


def create_server(
    directory: Path,
    host: str,
    port: int,
    terminal_dir: Path | None = None,
    current_target_dir: Path | None = None,
    extra_ignores: set[str] | None = None,
) -> ThreadingHTTPServer:
    SecretsScannerHandler.terminal_dir = (terminal_dir or Path.cwd()).resolve()
    SecretsScannerHandler.current_target_dir = current_target_dir.resolve() if current_target_dir else None
    SecretsScannerHandler.extra_ignores = extra_ignores or set()
    handler = partial(SecretsScannerHandler, directory=str(directory.resolve()))
    return ThreadingHTTPServer((host, port), handler)
