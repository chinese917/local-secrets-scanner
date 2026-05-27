# GitHub Secrets Scanner Plus

A practical secrets scanner for local projects and GitHub repositories. It detects leaked API keys, tokens, private keys, JWTs, hardcoded passwords, and high-entropy strings, then reports where they appear and how to respond.

This project is designed as a student-friendly open source security tool: small enough to understand, useful enough to demonstrate, and structured enough to keep improving.

## Features

- Scan local project folders.
- Scan GitHub repositories by URL with a temporary shallow clone.
- Detect common secrets with built-in rules.
- Detect unknown random-looking secrets with Shannon entropy.
- Ignore noisy folders such as `.git`, `node_modules`, `venv`, `dist`, and `build`.
- Print a terminal table with severity, rule, location, redacted secret, and advice.
- Generate JSON and HTML reports.
- Fail CI when medium, high, or critical findings appear.
- Include a GitHub Actions workflow example.

## Install

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e . pytest
```

## Usage

Scan a local project:

```bash
secret-scan ./my-project
```

Scan a GitHub repository:

```bash
secret-scan https://github.com/user/repo
```

Generate reports:

```bash
secret-scan ./my-project --json report.json --html report.html
```

Generate and serve a local static report site:

```bash
secret-scan ./my-project --site ./secrets-scanner-site --serve --port 8181
```

Then open:

```text
http://127.0.0.1:8181/
```

The local console includes two views:

- Report: click Risk, Critical, High, Medium, or Low cards to filter findings.
- Report: click `重新扫描当前目录` to rescan the CLI target directory through the local backend and watch progress.
- Report: scan history is stored in browser localStorage, grouped by project path and ordered by scan time.
- Scan: choose or drag a local project folder, then click the scan button. The PowerShell button opens a terminal in the directory where `secret-scan --serve` was started.

## DeepSeek AI Remediation

The local console can ask DeepSeek to generate a Chinese remediation plan after a scan.

Start the local console:

```bash
secret-scan /path/to/your-target-project --site ./secrets-scanner-site --serve --port 8181
```

On the first interactive scan, the CLI asks whether you want to use DeepSeek API assistance. If you answer `y`, it asks for your API key with hidden input, loads it only for the current process, rescans the target, and starts the local console.

Open `http://127.0.0.1:8181/` and click `生成 AI 修复方案`.

Inside the local console, the `打开 PowerShell` button and browser-based folder scan also check whether DeepSeek is connected. If it is not connected, the console opens a PowerShell prompt that asks whether to enable DeepSeek and accepts the key with hidden input.

When another `secret-scan --serve` command is started while a local console is already running, the CLI checks the running service first. If DeepSeek is already connected there, it skips the API key prompt and reuses the existing service after refreshing the static report files.

Do not use `secret-scan .` unless you really want to scan the current `github-secrets-scanner-plus` tool directory. Pass the path of the project you want to inspect.

Safety design:

- The browser sends findings only to the local server at `127.0.0.1`.
- The local server reads `DEEPSEEK_API_KEY` from your environment.
- Only redacted findings are sent to DeepSeek.
- Full source code and real secrets are not sent.
- Set `DEEPSEEK_MODEL` if you want to override the default model.
- If you enter the key through the CLI prompt, it is not written to disk and should not appear in shell history.
- If you enter the key through the console-triggered PowerShell prompt, it is sent only to the local `127.0.0.1` service and kept in memory for that running service.

Ignore extra folders:

```bash
secret-scan ./my-project --ignore samples --ignore fixtures
```

Fail only on critical findings:

```bash
secret-scan ./my-project --fail-on CRITICAL
```

## What It Detects

- AWS access keys
- GitHub tokens
- OpenAI API keys
- Google API keys
- Slack tokens
- Private key headers
- JWT tokens
- Hardcoded password, secret, API key, and token assignments
- High-entropy values that may be unknown secrets

## Example

```text
Found 2 potential secret(s) CRITICAL=0 HIGH=1 MEDIUM=1 LOW=0

HIGH    GitHub token                              config.env:3
MEDIUM  Hardcoded password or secret assignment  settings.py:12
```

Secrets are redacted in reports. You should still manually verify findings before rotating credentials or rewriting repository history.

## GitHub Actions

The repository includes `.github/workflows/secret-scan.yml`. After pushing this project to GitHub, the workflow can scan every push and pull request. The example workflow ignores `examples` and `tests` because they intentionally contain fake secrets for demonstration and unit tests.

## Roadmap

- Zip upload web scanner with FastAPI.
- Custom rule files in YAML.
- SARIF output for GitHub code scanning.
- Baseline mode to ignore known false positives.
- Pre-commit hook integration.
- Secret validation plugins for supported providers.

## Safety Notes

If a real secret is found:

1. Revoke or rotate it first.
2. Remove it from the current code.
3. Purge it from Git history if the repository was pushed.
4. Move future secrets to environment variables, CI secrets, or a secret manager.

## License

MIT
