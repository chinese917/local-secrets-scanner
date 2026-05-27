from pathlib import Path

from secret_scanner.scanner import scan_directory, scan_line


def test_detects_github_token() -> None:
    token = "ghp_" + "A" * 36
    findings = scan_line(f"GITHUB_TOKEN={token}", "demo.env", 1)
    assert any(finding.rule_id == "github-token" for finding in findings)


def test_detects_password_assignment() -> None:
    findings = scan_line("db_password = 'supersecret123'", "settings.py", 4)
    assert any(finding.rule_id == "password-assignment" for finding in findings)


def test_scans_directory_and_ignores_node_modules(tmp_path: Path) -> None:
    (tmp_path / "app.env").write_text("OPENAI_API_KEY=sk-" + "x" * 32, encoding="utf-8")
    node_modules = tmp_path / "node_modules"
    node_modules.mkdir()
    (node_modules / "ignored.env").write_text("AWS=AKIA1234567890ABCDEF", encoding="utf-8")

    findings = scan_directory(tmp_path)

    assert any(finding.rule_id == "openai-api-key" for finding in findings)
    assert all("node_modules" not in finding.file_path for finding in findings)
