from __future__ import annotations

import html
import json
import time
from collections import Counter
from pathlib import Path

from rich.console import Console

from .models import Finding, ScanStats


def severity_rank(severity: str) -> int:
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}.get(severity.upper(), 0)


def sorted_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda item: (-severity_rank(item.severity), item.file_path, item.line_number))


def print_terminal_report(findings: list[Finding]) -> None:
    console = Console()
    if not findings:
        console.print("[green]No secrets found.[/green]")
        return

    for finding in sorted_findings(findings):
        console.print(f"\n[bold]{finding.severity}[/bold] {finding.title}")
        console.print(f"  Location: {finding.file_path}:{finding.line_number}")
        console.print(f"  Secret:   {finding.redacted}")
        console.print(f"  Advice:   {finding.advice}")

    counts = Counter(finding.severity for finding in findings)
    console.print(
        f"\n[bold red]Found {len(findings)} potential secret(s)[/bold red] "
        f"CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']}"
    )


def print_filtered_terminal_report(findings: list[Finding], severity: str) -> None:
    severity = severity.upper()
    filtered = [finding for finding in findings if finding.severity.upper() == severity]
    console = Console()
    if not filtered:
        console.print(f"[yellow]No {severity} findings.[/yellow]")
        return
    for finding in sorted_findings(filtered):
        console.print(f"\n[bold]{finding.severity}[/bold] {finding.title}")
        console.print(f"  Location: {finding.file_path}:{finding.line_number}")
        console.print(f"  Secret:   {finding.redacted}")
        console.print(f"  Advice:   {finding.advice}")
    console.print(f"\n[bold]{severity} findings:[/bold] {len(filtered)}")


def write_json_report(findings: list[Finding], output: Path, stats: ScanStats | None = None) -> None:
    payload = {
        "summary": Counter(finding.severity for finding in findings),
        "stats": (stats or ScanStats()).to_dict(),
        "findings": [finding.to_dict() for finding in sorted_findings(findings)],
    }
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def write_html_report(findings: list[Finding], output: Path) -> None:
    rows = []
    for finding in sorted_findings(findings):
        rows.append(
            "<tr>"
            f"<td class='sev {finding.severity.lower()}'>{html.escape(finding.severity)}</td>"
            f"<td>{html.escape(finding.title)}</td>"
            f"<td><code>{html.escape(finding.file_path)}:{finding.line_number}</code></td>"
            f"<td><code>{html.escape(finding.redacted)}</code></td>"
            f"<td>{html.escape(finding.advice)}</td>"
            "</tr>"
        )

    counts = Counter(finding.severity for finding in findings)
    document = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Secrets Scan Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 32px; color: #17202a; }}
    h1 {{ margin-bottom: 8px; }}
    .summary {{ display: flex; gap: 12px; margin: 20px 0; flex-wrap: wrap; }}
    .pill {{ border: 1px solid #d5d8dc; border-radius: 6px; padding: 8px 12px; background: #fafafa; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border-bottom: 1px solid #e5e8e8; padding: 10px; text-align: left; vertical-align: top; }}
    th {{ background: #f4f6f7; }}
    code {{ background: #f8f9f9; padding: 2px 4px; border-radius: 4px; }}
    .sev {{ font-weight: 700; }}
    .critical {{ color: #922b21; }}
    .high {{ color: #b03a2e; }}
    .medium {{ color: #af601a; }}
    .low {{ color: #2874a6; }}
  </style>
</head>
<body>
  <h1>Secrets Scan Report</h1>
  <p>Potential secrets should be manually verified before taking destructive action.</p>
  <div class="summary">
    <div class="pill">Total: {len(findings)}</div>
    <div class="pill">Critical: {counts["CRITICAL"]}</div>
    <div class="pill">High: {counts["HIGH"]}</div>
    <div class="pill">Medium: {counts["MEDIUM"]}</div>
    <div class="pill">Low: {counts["LOW"]}</div>
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Rule</th><th>Location</th><th>Secret</th><th>Advice</th></tr>
    </thead>
    <tbody>
      {''.join(rows) if rows else '<tr><td colspan="5">No secrets found.</td></tr>'}
    </tbody>
  </table>
</body>
</html>
"""
    output.write_text(document, encoding="utf-8")


SITE_TEMPLATE = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Secrets-Scanner 本地控制台</title>
  <style>
    :root {
      --bg: #f4f7fb;
      --ink: #111827;
      --panel: #ffffff;
      --muted: #667085;
      --line: #d9e2ec;
      --critical: #8b1e1e;
      --high: #c0392b;
      --medium: #b56b00;
      --low: #1f6fae;
      --accent: #14b8a6;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    header {
      background: #111827;
      border-bottom: 4px solid var(--accent);
      color: white;
      padding: 28px 0 26px;
    }
    .wrap { width: min(1180px, calc(100vw - 36px)); margin: 0 auto; }
    .topbar { display: flex; justify-content: space-between; align-items: center; gap: 16px; margin-bottom: 26px; }
    .brand { color: #99f6e4; font-weight: 800; }
    nav { display: flex; gap: 8px; }
    button {
      border: 0;
      border-radius: 7px;
      cursor: pointer;
      font: inherit;
      font-weight: 800;
    }
    .nav-btn { background: rgba(255,255,255,.08); color: #dbeafe; padding: 9px 14px; }
    .nav-btn.active { background: white; color: #111827; }
    h1 { margin: 0 0 8px; font-size: clamp(30px, 5vw, 52px); line-height: 1.05; letter-spacing: 0; }
    .sub { color: #cbd5e1; margin: 0; overflow-wrap: anywhere; }
    main { padding: 28px 0 46px; }
    .view { display: none; }
    .view.active { display: block; }
    .summary { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 12px; margin-bottom: 24px; }
    .metric {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      min-height: 98px;
      padding: 15px;
      text-align: left;
      color: var(--ink);
      transition: transform .12s ease, border-color .12s ease;
    }
    .metric:hover { transform: translateY(-1px); border-color: #94a3b8; }
    .metric.active { outline: 3px solid rgba(20,184,166,.22); border-color: var(--accent); }
    .metric.risk { background: #111827; border-color: #111827; color: white; }
    .metric .label { display: block; color: var(--muted); font-size: 13px; font-weight: 800; }
    .metric.risk .label { color: #cbd5e1; }
    .metric strong { display: block; margin-top: 8px; font-size: 30px; line-height: 1; }
    .panel { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 18px; margin-bottom: 16px; }
    .panel h2, .panel h3 { margin: 0 0 10px; }
    .panel p { color: var(--muted); margin: 0 0 12px; }
    .scan-grid { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 16px; align-items: stretch; }
    textarea {
      width: 100%;
      min-height: 170px;
      resize: vertical;
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 12px;
      font-family: "Cascadia Mono", Consolas, monospace;
      font-size: 14px;
      background: #0f172a;
      color: #e2e8f0;
    }
    .dropzone {
      min-height: 170px;
      border: 2px dashed #9fb3c8;
      border-radius: 8px;
      background: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      text-align: center;
      padding: 24px;
      cursor: pointer;
    }
    .dropzone.dragover { border-color: var(--accent); background: #ecfeff; }
    .primary { background: #111827; color: white; padding: 11px 16px; margin-top: 12px; }
    .secondary { background: #0f766e; color: white; padding: 10px 14px; }
    .progress-area { margin-top: 28px; }
    .progress-meta { display: flex; justify-content: space-between; gap: 12px; color: var(--muted); font-weight: 800; margin-bottom: 8px; }
    .progress-track { height: 18px; border-radius: 999px; background: #e5edf6; overflow: hidden; border: 1px solid #d6e0eb; }
    .progress-fill { width: 0%; height: 100%; background: linear-gradient(90deg, #14b8a6, #2563eb); transition: width .16s ease; }
    .progress-detail { margin-top: 8px; color: var(--muted); font-size: 14px; }
    .toolbar { display: flex; justify-content: space-between; align-items: flex-end; gap: 12px; margin: 10px 0 14px; }
    .toolbar h2 { margin: 0; }
    .toolbar p { margin: 4px 0 0; color: var(--muted); }
    .findings { display: grid; gap: 12px; }
    .severity-block { display: grid; gap: 12px; margin-bottom: 22px; }
    .severity-title { margin: 18px 0 10px; font-size: 22px; }
    .finding { background: var(--panel); border: 1px solid var(--line); border-left: 5px solid #94a3b8; border-radius: 8px; padding: 16px; }
    .severity-critical { border-left-color: var(--critical); }
    .severity-high { border-left-color: var(--high); }
    .severity-medium { border-left-color: var(--medium); }
    .severity-low { border-left-color: var(--low); }
    .finding-head { display: flex; align-items: center; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
    .finding h3 { margin: 0; font-size: 18px; }
    .badge { display: inline-flex; justify-content: center; min-width: 76px; border-radius: 999px; background: #eef2f7; padding: 5px 9px; font-size: 12px; font-weight: 800; }
    dl { display: grid; grid-template-columns: 1fr 1fr 2fr; gap: 12px; margin: 0; }
    dt { color: var(--muted); font-size: 12px; font-weight: 800; }
    dd { margin: 4px 0 0; overflow-wrap: anywhere; }
    code { background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 5px; padding: 2px 5px; font-family: "Cascadia Mono", Consolas, monospace; font-size: .92em; }
    .empty { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 28px; color: var(--muted); }
    .cmd-output { margin-top: 12px; border-radius: 8px; background: #0f172a; color: #e2e8f0; padding: 12px; min-height: 74px; white-space: pre-wrap; font-family: "Cascadia Mono", Consolas, monospace; font-size: 13px; }
    .ai-box { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 18px; margin-bottom: 18px; }
    .ai-box h2 { margin: 0 0 8px; }
    .ai-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 12px; }
    .ai-status { color: var(--muted); font-size: 14px; }
    .ai-result { display: none; margin-top: 14px; background: #f8fafc; border: 1px solid #dbe5ef; border-radius: 8px; padding: 18px; }
    .ai-result h1, .ai-result h2, .ai-result h3 { margin: 18px 0 8px; line-height: 1.25; }
    .ai-result h1 { font-size: 24px; }
    .ai-result h2 { font-size: 21px; border-bottom: 1px solid #dbe5ef; padding-bottom: 6px; }
    .ai-result h3 { font-size: 18px; }
    .ai-result p { margin: 8px 0; }
    .ai-result ul, .ai-result ol { margin: 8px 0 12px 24px; padding: 0; }
    .ai-result li { margin: 5px 0; }
    .ai-result code { background: #eef2f7; border: 1px solid #d5dde8; color: #111827; }
    .ai-result pre { background: #111827; color: #e2e8f0; border-radius: 8px; padding: 12px; overflow-x: auto; }
    .ai-result pre code { background: transparent; border: 0; color: inherit; padding: 0; }
    .ai-result strong { font-weight: 900; }
    .rescan-box, .log-box { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 18px; margin-bottom: 18px; }
    .rescan-box h2, .log-box h2 { margin: 0 0 8px; }
    .rescan-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin: 12px 0; }
    .small-progress { margin-top: 10px; }
    .log-layout { display: grid; grid-template-columns: 330px minmax(0, 1fr); gap: 14px; }
    .log-list, .log-runs { display: grid; gap: 10px; align-content: start; }
    .log-path, .log-run { width: 100%; text-align: left; background: #ffffff; border: 1px solid #dbe5ef; color: #111827; padding: 12px; }
    .log-path { overflow-wrap: anywhere; }
    .log-path.active, .log-run.active { border-color: var(--accent); outline: 2px solid rgba(20,184,166,.22); }
    .log-run strong { display: block; margin-bottom: 4px; }
    .log-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 8px; align-items: stretch; }
    .delete-log { background: #fee2e2; color: #991b1b; border: 1px solid #fecaca; padding: 8px 10px; min-width: 54px; }
    .delete-log:hover { background: #fecaca; }
    .modal-backdrop { display: none; position: fixed; inset: 0; background: rgba(15,23,42,.58); z-index: 30; padding: 32px; overflow: auto; }
    .modal-backdrop.active { display: block; }
    .modal { width: min(1040px, calc(100vw - 40px)); margin: 0 auto; background: #ffffff; border-radius: 8px; padding: 22px; box-shadow: 0 20px 60px rgba(0,0,0,.24); }
    .modal-head { display: flex; justify-content: space-between; align-items: start; gap: 16px; margin-bottom: 12px; }
    .modal-head h2 { margin: 0; }
    .modal-close { background: #111827; color: #ffffff; padding: 8px 12px; }
    .modal-body { display: grid; gap: 14px; }
    .modal-summary { display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 10px; }
    .modal-filter { background: #ffffff; border: 1px solid #dbe5ef; color: #111827; padding: 12px; text-align: left; min-height: 82px; }
    .modal-filter.active { border-color: var(--accent); outline: 2px solid rgba(20,184,166,.22); }
    .modal-filter.risk { background: #111827; border-color: #111827; color: #ffffff; }
    .modal-filter span { display: block; color: var(--muted); font-size: 12px; }
    .modal-filter.risk span { color: #cbd5e1; }
    .modal-filter strong { display: block; margin-top: 6px; font-size: 24px; }
    .modal-findings { display: grid; gap: 12px; }
    footer { color: var(--muted); padding-bottom: 30px; font-size: 13px; }
    input[type="file"] { display: none; }
    @media (max-width: 920px) {
      .summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .scan-grid { grid-template-columns: 1fr; }
      .log-layout { grid-template-columns: 1fr; }
      .modal-summary { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      dl { grid-template-columns: 1fr; }
      .toolbar { align-items: flex-start; flex-direction: column; }
    }
  </style>
</head>
<body>
  <header>
    <div class="wrap">
      <div class="topbar">
        <div class="brand">Secrets-Scanner v0.1.0</div>
        <nav>
          <button class="nav-btn active" data-view="report">报告</button>
          <button class="nav-btn" data-view="scan">扫描</button>
          <button class="nav-btn" data-view="logs">日志</button>
        </nav>
      </div>
      <h1>本地敏感信息扫描控制台</h1>
      <p class="sub" id="targetLine">当前目标：__TARGET__</p>
    </div>
  </header>
  <main class="wrap">
    <section id="report" class="view active">
      <section class="summary" id="summaryCards"></section>
      <section class="ai-box">
        <h2>AI 修复方案</h2>
        <p>将脱敏后的扫描结果发送到本地代理，再由本地代理调用 DeepSeek。不会发送真实密钥或完整源码。</p>
        <div class="ai-actions">
          <button class="secondary" id="aiButton">生成 AI 修复方案</button>
        </div>
        <div class="ai-result" id="aiResult"></div>
      </section>
      <section class="rescan-box">
        <h2>重新扫描当前目录</h2>
        <p>重新扫描 CLI 启动时指定的当前目标目录，完成后会更新本页结果并写入扫描日志。</p>
        <div class="rescan-actions">
          <button class="secondary" id="rescanButton">重新扫描当前目录</button>
          <span class="ai-status" id="rescanStatus">等待操作。</span>
        </div>
        <div class="small-progress">
          <div class="progress-meta">
            <span id="rescanProgressText">等待扫描</span>
            <span id="rescanPercent">0%</span>
          </div>
          <div class="progress-track"><div class="progress-fill" id="rescanProgressFill"></div></div>
        </div>
      </section>
      <section class="toolbar">
        <div>
          <h2 id="findingTitle">风险详情</h2>
          <p>点击上方卡片可切换查看 Risk、Critical、High、Medium、Low 对应详情。</p>
        </div>
      </section>
      <section class="findings" id="findings"></section>
    </section>
    <section id="scan" class="view">
      <div class="scan-grid">
        <section class="panel">
          <h2>快速打开 PowerShell</h2>
          <p>点击按钮会打开当前运行 Secrets-Scanner 服务所在目录的 PowerShell 窗口，适合继续执行 CLI 扫描、配置 DeepSeek API Key 或提交 Git。</p>
          <button class="primary" id="openTerminalButton">打开 PowerShell</button>
          <div class="cmd-output" id="terminalOutput">等待打开本地命令行。</div>
        </section>
        <section class="panel">
          <h2>选择或拖拽项目文件夹</h2>
          <p>浏览器会在你授权后读取文件夹内容，扫描操作在本地页面内完成。</p>
          <label class="dropzone" id="dropzone" for="folderInput">
            <span id="dropText">拖拽文件夹到这里，或点击选择本地项目文件夹</span>
          </label>
          <input id="folderInput" type="file" webkitdirectory directory multiple>
          <button class="primary" id="scanButton">确认扫描</button>
          <div class="progress-area" aria-live="polite">
            <div class="progress-meta">
              <span id="progressStatus">等待扫描</span>
              <span id="progressPercent">0%</span>
            </div>
            <div class="progress-track"><div class="progress-fill" id="progressFill"></div></div>
            <div class="progress-detail" id="progressDetail">选择文件夹后点击“确认扫描”。</div>
          </div>
        </section>
      </div>
    </section>
    <section id="logs" class="view">
      <section class="log-box">
        <h2>扫描日志</h2>
        <p>左侧为项目路径，右侧为该项目的历次扫描。点击某次扫描会弹出完整详情。</p>
        <div class="log-layout">
          <div class="log-list" id="scanLogProjects"></div>
          <div class="log-runs" id="scanLogRuns">请选择一个项目路径。</div>
        </div>
      </section>
    </section>
  </main>
  <div class="modal-backdrop" id="logModal">
    <div class="modal">
      <div class="modal-head">
        <h2 id="logModalTitle">扫描详情</h2>
        <button class="modal-close" id="logModalClose">关闭</button>
      </div>
      <div class="modal-body" id="logModalBody"></div>
    </div>
  </div>
  <footer class="wrap">报告只展示脱敏值。浏览器前端扫描适合本地预览；CLI 扫描更适合 CI 和完整工程检查。</footer>
  <script>
    const initialData = __INITIAL_DATA__;
    let findings = initialData.findings || [];
    let selectedFiles = [];
    let currentFilter = "risk";
    let currentAiRemediation = "";
    let currentLogId = null;
    let currentLogTarget = null;
    let modalFilter = "risk";
    const scanLogKey = "secretsScanner.scanLogs.v1";
    const deletedLogTargetsKey = "secretsScanner.deletedLogTargets.v1";
    const titleMap = {
      "AWS access key": "AWS 访问密钥",
      "GitHub token": "GitHub 令牌",
      "OpenAI API key": "OpenAI API 密钥",
      "Google API key": "Google API 密钥",
      "Slack token": "Slack 令牌",
      "Private key material": "私钥材料",
      "JWT token": "JWT 令牌",
      "Hardcoded password or secret assignment": "硬编码密码或密钥赋值",
      "High entropy token": "高熵疑似密钥"
    };
    const adviceMap = {
      "AWS access key": "立即轮换 AWS 密钥，从源码历史中移除，并迁移到密钥管理服务。",
      "GitHub token": "在 GitHub 设置中撤销该令牌，并将后续令牌放入 CI Secrets。",
      "OpenAI API key": "撤销该 API Key，重新创建，并通过环境变量读取。",
      "Google API key": "在 Google Cloud Console 中限制并轮换该密钥。",
      "Slack token": "撤销 Slack 令牌，并改用工作区安全存储。",
      "Private key material": "将该私钥视为已泄露，立即轮换并清理仓库历史。",
      "JWT token": "不要提交 JWT。确认令牌是否仍有效，必要时撤销。",
      "Hardcoded password or secret assignment": "将该值迁移到环境变量、CI Secrets 或密钥管理服务。",
      "High entropy token": "人工确认该值是否为真实密钥；如是，请轮换并移出源码。"
    };
    const rules = [
      {id:"aws-access-key", title:"AWS access key", severity:"HIGH", regex:/\\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\\b/g},
      {id:"github-token", title:"GitHub token", severity:"HIGH", regex:/\\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255})\\b/g},
      {id:"openai-api-key", title:"OpenAI API key", severity:"HIGH", regex:/\\b(sk-[A-Za-z0-9_-]{20,})\\b/g},
      {id:"google-api-key", title:"Google API key", severity:"HIGH", regex:/\\b(AIza[0-9A-Za-z_-]{35})\\b/g},
      {id:"slack-token", title:"Slack token", severity:"HIGH", regex:/\\b(xox[baprs]-[A-Za-z0-9-]{10,})\\b/g},
      {id:"private-key", title:"Private key material", severity:"CRITICAL", regex:/-----BEGIN (?:RSA |DSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g},
      {id:"jwt-token", title:"JWT token", severity:"MEDIUM", regex:/\\b(eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{10,})\\b/g},
      {id:"password-assignment", title:"Hardcoded password or secret assignment", severity:"MEDIUM", regex:/\\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|db[_-]?password)\\b\\s*[:=]\\s*['"]?([^'"\\s#]{8,})/gi, group:2}
    ];
    const secretContextRe = /\\b(secret|token|api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|credential|password|passwd|private[_-]?key)\\b/i;
    const placeholderValues = new Set(["secret", "redacted", "token", "password", "passwd", "example", "changeme", "change_me", "your_secret", "your_token", "your_password", "placeholder", "undefined", "null", "none", "true", "false"]);
    const codePrefixes = ["$", "%", "process.", "os.", "env.", "settings.", "config.", "self.", "this.", "item.", "rule.", "match.", "finding.", "args.", "kwargs."];
    function countsOf(items) {
      return items.reduce((acc, item) => {
        acc[item.severity] = (acc[item.severity] || 0) + 1;
        return acc;
      }, {CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0});
    }
    function riskLabel(counts) {
      if (counts.CRITICAL) return "严重";
      if (counts.HIGH) return "高危";
      if (counts.MEDIUM) return "中危";
      if (counts.LOW) return "低危";
      return "安全";
    }
    function redact(secret) {
      if (!secret) return "";
      if (secret.length <= 8) return "*".repeat(secret.length);
      return secret.slice(0, 4) + "*".repeat(Math.min(16, secret.length - 8)) + secret.slice(-4);
    }
    function entropy(value) {
      if (!value) return 0;
      const counts = {};
      for (const ch of value) counts[ch] = (counts[ch] || 0) + 1;
      return Object.values(counts).reduce((sum, count) => {
        const p = count / value.length;
        return sum - p * Math.log2(p);
      }, 0);
    }
    function shouldSkipPasswordValue(secret) {
      const normalized = secret.replace(/^['"`]+|['"`;,]+$/g, "").toLowerCase();
      return placeholderValues.has(normalized)
        || /[{}()[\\]]/.test(secret)
        || codePrefixes.some(prefix => normalized.startsWith(prefix))
        || (/^[a-z]+$/i.test(normalized) && normalized.length < 14)
        || /^\\d+$/.test(normalized);
    }
    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, ch => ({"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;","'":"&#039;"}[ch]));
    }
    function renderMarkdown(markdown) {
      const escaped = escapeHtml(markdown || "");
      const lines = escaped.split(/\\r?\\n/);
      let html = "";
      let listType = null;
      const closeList = () => {
        if (listType) {
          html += `</${listType}>`;
          listType = null;
        }
      };
      for (let raw of lines) {
        const line = raw.trim();
        if (!line || line === "---") {
          closeList();
          continue;
        }
        if (line.startsWith("### ")) {
          closeList();
          html += `<h3>${inlineMarkdown(line.slice(4))}</h3>`;
        } else if (line.startsWith("## ")) {
          closeList();
          html += `<h2>${inlineMarkdown(line.slice(3))}</h2>`;
        } else if (line.startsWith("# ")) {
          closeList();
          html += `<h1>${inlineMarkdown(line.slice(2))}</h1>`;
        } else if (/^\\d+\\.\\s+/.test(line)) {
          if (listType !== "ol") {
            closeList();
            html += "<ol>";
            listType = "ol";
          }
          html += `<li>${inlineMarkdown(line.replace(/^\\d+\\.\\s+/, ""))}</li>`;
        } else if (/^-\\s+/.test(line)) {
          if (listType !== "ul") {
            closeList();
            html += "<ul>";
            listType = "ul";
          }
          html += `<li>${inlineMarkdown(line.replace(/^-\\s+/, ""))}</li>`;
        } else {
          closeList();
          html += `<p>${inlineMarkdown(line)}</p>`;
        }
      }
      closeList();
      return html || "<p>没有返回内容。</p>";
    }
    function inlineMarkdown(value) {
      return value
        .replace(/`([^`]+)`/g, "<code>$1</code>")
        .replace(/\\*\\*([^*]+)\\*\\*/g, "<strong>$1</strong>");
    }
    function localizeTitle(title) { return titleMap[title] || title; }
    function localizeAdvice(title, advice) { return adviceMap[title] || advice || "请人工确认该风险。"; }
    function nowText() {
      return new Date().toLocaleString("zh-CN", {hour12: false});
    }
    function logId(target, timestamp, items) {
      return `${target}::${timestamp}::${items.length}`;
    }
    function loadScanLogs() {
      try {
        return JSON.parse(localStorage.getItem(scanLogKey) || "[]");
      } catch (_) {
        return [];
      }
    }
    function storeScanLogs(logs) {
      localStorage.setItem(scanLogKey, JSON.stringify(logs.slice(0, 200)));
    }
    function loadDeletedLogTargets() {
      try {
        return JSON.parse(localStorage.getItem(deletedLogTargetsKey) || "[]");
      } catch (_) {
        return [];
      }
    }
    function storeDeletedLogTargets(targets) {
      localStorage.setItem(deletedLogTargetsKey, JSON.stringify([...new Set(targets)]));
    }
    function markLogTargetActive(target) {
      storeDeletedLogTargets(loadDeletedLogTargets().filter(item => item !== target));
    }
    function summarizeFindings(items) {
      const counts = countsOf(items);
      return `Critical ${counts.CRITICAL} / High ${counts.HIGH} / Medium ${counts.MEDIUM} / Low ${counts.LOW} / Total ${items.length}`;
    }
    function saveScanLog(target, items, aiRemediation = "") {
      markLogTargetActive(target);
      const timestamp = nowText();
      const entry = {
        id: logId(target, timestamp, items),
        target,
        timestamp,
        findings: items,
        aiRemediation
      };
      const logs = loadScanLogs().filter(item => item.id !== entry.id);
      logs.unshift(entry);
      storeScanLogs(logs);
      currentLogId = entry.id;
      currentLogTarget = target;
      renderScanLogs();
      return entry.id;
    }
    function saveInitialScanLog() {
      const target = initialData.target || "初始扫描";
      if (loadDeletedLogTargets().includes(target)) return;
      const timestamp = initialData.generated_at || nowText();
      const entry = {
        id: `initial::${target}::${timestamp}::${(initialData.findings || []).length}`,
        target,
        timestamp,
        findings: initialData.findings || [],
        aiRemediation: ""
      };
      const logs = loadScanLogs();
      if (!logs.some(item => item.id === entry.id)) {
        logs.unshift(entry);
        storeScanLogs(logs);
      }
      currentLogId = entry.id;
      currentLogTarget = target;
    }
    function updateCurrentLogAi(remediation) {
      if (!currentLogId) return;
      const logs = loadScanLogs();
      const log = logs.find(item => item.id === currentLogId);
      if (!log) return;
      log.aiRemediation = remediation;
      storeScanLogs(logs);
      renderScanLogs();
    }
    function renderScanLogs() {
      const logs = loadScanLogs();
      const projectList = document.getElementById("scanLogProjects");
      const runsList = document.getElementById("scanLogRuns");
      if (!logs.length) {
        projectList.innerHTML = `<div class="empty">暂无扫描日志。</div>`;
        runsList.textContent = "请选择一个项目路径。";
        return;
      }
      const groups = logs.reduce((acc, item) => {
        (acc[item.target] ||= []).push(item);
        return acc;
      }, {});
      if (!currentLogTarget || !groups[currentLogTarget]) currentLogTarget = Object.keys(groups)[0];
      projectList.innerHTML = Object.entries(groups).map(([target, entries]) => `
        <div class="log-row">
          <button class="log-path ${target === currentLogTarget ? "active" : ""}" data-log-target="${escapeHtml(target)}">
            <strong>项目路径</strong><br>${escapeHtml(target)}<br>
            <span>${entries.length} 次扫描</span>
          </button>
          <button class="delete-log" data-delete-target="${escapeHtml(target)}">删除</button>
        </div>
      `).join("");
      document.querySelectorAll("[data-log-target]").forEach(button => {
        button.addEventListener("click", () => {
          currentLogTarget = button.dataset.logTarget;
          currentLogId = null;
          renderScanLogs();
        });
      });
      document.querySelectorAll("[data-delete-target]").forEach(button => {
        button.addEventListener("click", () => deleteProjectLogs(button.dataset.deleteTarget));
      });
      const entries = (groups[currentLogTarget] || []).slice().sort((a, b) => String(b.timestamp).localeCompare(String(a.timestamp)));
      runsList.innerHTML = entries.map((entry, index) => `
        <div class="log-row">
          <button class="log-run ${entry.id === currentLogId ? "active" : ""}" data-log-id="${escapeHtml(entry.id)}">
            <strong>第 ${entries.length - index} 次扫描</strong>
            <span>${escapeHtml(entry.timestamp)}</span><br>
            <span>${escapeHtml(summarizeFindings(entry.findings || []))}</span>
          </button>
          <button class="delete-log" data-delete-log-id="${escapeHtml(entry.id)}">删除</button>
        </div>
      `).join("") || "该项目暂无扫描记录。";
      document.querySelectorAll("[data-log-id]").forEach(button => {
        button.addEventListener("click", () => openScanLogModal(button.dataset.logId));
      });
      document.querySelectorAll("[data-delete-log-id]").forEach(button => {
        button.addEventListener("click", () => deleteSingleLog(button.dataset.deleteLogId));
      });
    }
    function deleteProjectLogs(target) {
      if (!confirm(`确定删除项目路径「${target}」下的所有扫描日志吗？`)) return;
      const logs = loadScanLogs().filter(item => item.target !== target);
      storeScanLogs(logs);
      storeDeletedLogTargets([...loadDeletedLogTargets(), target]);
      if (currentLogTarget === target) {
        currentLogTarget = logs[0]?.target || null;
        currentLogId = null;
      }
      renderScanLogs();
    }
    function deleteSingleLog(id) {
      const logs = loadScanLogs();
      const log = logs.find(item => item.id === id);
      if (!log) return;
      if (!confirm(`确定删除「${log.target}」在 ${log.timestamp} 的扫描日志吗？`)) return;
      const nextLogs = logs.filter(item => item.id !== id);
      storeScanLogs(nextLogs);
      if (!nextLogs.some(item => item.target === log.target)) {
        storeDeletedLogTargets([...loadDeletedLogTargets(), log.target]);
      }
      if (currentLogId === id) currentLogId = null;
      if (!nextLogs.some(item => item.target === currentLogTarget)) {
        currentLogTarget = nextLogs[0]?.target || null;
      }
      closeScanLogModal();
      renderScanLogs();
    }
    function openScanLogModal(id) {
      const log = loadScanLogs().find(item => item.id === id);
      if (!log) return;
      currentLogId = id;
      currentLogTarget = log.target;
      modalFilter = "risk";
      renderScanLogModal(log);
      document.getElementById("logModal").classList.add("active");
      renderScanLogs();
    }
    function renderScanLogModal(log) {
      const counts = countsOf(log.findings || []);
      document.getElementById("logModalTitle").textContent = `第 ${scanNumberForLog(log)} 次扫描详情`;
      document.getElementById("logModalBody").innerHTML = `
        <p><strong>项目路径：</strong>${escapeHtml(log.target)}</p>
        <p><strong>扫描时间：</strong>${escapeHtml(log.timestamp)}</p>
        <section class="modal-summary">
          ${modalFilterButton("risk", "Risk", riskLabel(counts), log)}
          ${modalFilterButton("critical", "Critical", counts.CRITICAL, log)}
          ${modalFilterButton("high", "High", counts.HIGH, log)}
          ${modalFilterButton("medium", "Medium", counts.MEDIUM, log)}
          ${modalFilterButton("low", "Low", counts.LOW, log)}
          ${modalFilterButton("all", "全部风险", (log.findings || []).length, log)}
        </section>
        <h3>AI 分析报告</h3>
        <div class="ai-result" style="display:block">${log.aiRemediation ? renderMarkdown(log.aiRemediation) : "<p>本次扫描暂无 AI 分析报告。</p>"}</div>
      `;
      document.querySelectorAll("[data-modal-filter]").forEach(button => {
        button.addEventListener("click", () => {
          modalFilter = button.dataset.modalFilter;
          renderScanLogModal(log);
        });
      });
    }
    function modalFilterButton(key, label, value, log) {
      return `
        <button class="modal-filter ${key === "risk" ? "risk" : ""} ${modalFilter === key ? "active" : ""}" data-modal-filter="${key}">
          <span>${label}</span>
          <strong>${escapeHtml(value)}</strong>
        </button>
      `;
    }
    function scanNumberForLog(log) {
      const entries = loadScanLogs()
        .filter(item => item.target === log.target)
        .slice()
        .sort((a, b) => String(a.timestamp).localeCompare(String(b.timestamp)));
      const index = entries.findIndex(item => item.id === log.id);
      return index >= 0 ? index + 1 : 1;
    }
    function closeScanLogModal() {
      document.getElementById("logModal").classList.remove("active");
    }
    function setProgress(percent, status, detail) {
      const safePercent = Math.max(0, Math.min(100, Math.round(percent)));
      document.getElementById("progressFill").style.width = `${safePercent}%`;
      document.getElementById("progressPercent").textContent = `${safePercent}%`;
      document.getElementById("progressStatus").textContent = status;
      document.getElementById("progressDetail").textContent = detail;
    }
    function nextFrame() {
      return new Promise(resolve => requestAnimationFrame(resolve));
    }
    function renderSummary() {
      const counts = countsOf(findings);
      const cards = [
        ["risk", "Risk", riskLabel(counts)],
        ["critical", "Critical", counts.CRITICAL],
        ["high", "High", counts.HIGH],
        ["medium", "Medium", counts.MEDIUM],
        ["low", "Low", counts.LOW],
        ["all", "全部风险", findings.length]
      ];
      document.getElementById("summaryCards").innerHTML = cards.map(([key, label, value]) => `
        <button class="metric ${key === "risk" ? "risk" : ""} ${currentFilter === key ? "active" : ""}" data-filter="${key}">
          <span class="label">${label}</span>
          <strong>${value}</strong>
        </button>
      `).join("");
      document.querySelectorAll("[data-filter]").forEach(btn => {
        btn.addEventListener("click", () => {
          currentFilter = btn.dataset.filter;
          render();
        });
      });
    }
    function filteredFindings() {
      if (currentFilter === "risk" || currentFilter === "all") return findings;
      return findings.filter(item => item.severity.toLowerCase() === currentFilter);
    }
    function renderFindings() {
      const items = filteredFindings();
      document.getElementById("findingTitle").textContent = currentFilter === "risk" ? "全部风险详情" : `${currentFilter.toUpperCase()} 风险详情`;
      if (!items.length) {
        document.getElementById("findings").innerHTML = `<div class="empty">当前分类没有发现风险。</div>`;
        return;
      }
      document.getElementById("findings").innerHTML = ["CRITICAL", "HIGH", "MEDIUM", "LOW"].map(sev => {
        const group = items.filter(item => item.severity === sev);
        if (!group.length) return "";
        return `<h3 class="severity-title">${sev}</h3><div class="severity-block">${group.map(renderFinding).join("")}</div>`;
      }).join("");
    }
    function renderFinding(item) {
      return `
        <article class="finding severity-${item.severity.toLowerCase()}">
          <div class="finding-head"><span class="badge">${item.severity}</span><h3>${escapeHtml(localizeTitle(item.title))}</h3></div>
          <dl>
            <div><dt>位置</dt><dd><code>${escapeHtml(item.file_path)}:${item.line_number}</code></dd></div>
            <div><dt>脱敏密钥</dt><dd><code>${escapeHtml(item.redacted || item.secret)}</code></dd></div>
            <div><dt>修复建议</dt><dd>${escapeHtml(localizeAdvice(item.title, item.advice))}</dd></div>
          </dl>
        </article>`;
    }
    function aiPayload() {
      return {
        target: document.getElementById("targetLine").textContent.replace("当前目标：", ""),
        findings: findings.map(item => ({
          severity: item.severity,
          title: item.title,
          file_path: item.file_path,
          line_number: item.line_number,
          redacted: item.redacted || item.secret,
          advice: item.advice
        }))
      };
    }
    async function requestAiRemediation() {
      const aiButton = document.getElementById("aiButton");
      const aiResult = document.getElementById("aiResult");
      if (!findings.length) {
        aiResult.style.display = "block";
        aiResult.textContent = "当前没有风险项，无需生成修复方案。";
        return;
      }
      aiButton.disabled = true;
      aiButton.textContent = "生成中...";
      aiResult.style.display = "block";
      aiResult.textContent = "正在分析脱敏扫描结果...";
      try {
        const response = await fetch("/api/ai-remediation", {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify(aiPayload())
        });
        const data = await response.json();
        if (!data.ok) throw new Error(data.error || "AI 修复方案生成失败。");
        currentAiRemediation = data.remediation;
        updateCurrentLogAi(data.remediation);
        aiResult.innerHTML = renderMarkdown(data.remediation);
      } catch (error) {
        aiResult.textContent = String(error.message || error);
      } finally {
        aiButton.disabled = false;
        aiButton.textContent = "生成 AI 修复方案";
      }
    }
    async function openTerminal() {
      const terminalOutput = document.getElementById("terminalOutput");
      terminalOutput.textContent = "正在检查 DeepSeek API 状态并打开 PowerShell...";
      try {
        const response = await fetch("/api/open-terminal", {method: "POST"});
        const data = await response.json();
        if (!data.ok) throw new Error(data.error || "打开 PowerShell 失败。");
        terminalOutput.textContent = `已打开 PowerShell：${data.path}。如果尚未连接 DeepSeek，命令行会询问是否启用。`;
      } catch (error) {
        terminalOutput.textContent = `打开失败：${error.message || error}`;
      }
    }
    async function ensureAiPrompted(contextText) {
      try {
        const statusResponse = await fetch("/api/ai-status", {method: "POST"});
        const status = await statusResponse.json();
        if (status.ok && status.configured) return true;

        const terminalOutput = document.getElementById("terminalOutput");
        terminalOutput.textContent = `${contextText}：当前未连接 DeepSeek，已打开命令行询问是否启用 API。`;
        await fetch("/api/configure-ai", {method: "POST"});
        return false;
      } catch (error) {
        document.getElementById("terminalOutput").textContent = `DeepSeek 状态检查失败：${error.message || error}`;
        return false;
      }
    }
    function render() {
      renderSummary();
      renderFindings();
    }
    function applyScanResult(target, items, aiRemediation = "") {
      findings = items || [];
      currentAiRemediation = aiRemediation || "";
      currentFilter = "risk";
      document.getElementById("targetLine").textContent = `当前目标：${target}`;
      render();
      saveScanLog(target, findings, currentAiRemediation);
    }
    function switchView(name) {
      document.querySelectorAll(".view").forEach(view => view.classList.toggle("active", view.id === name));
      document.querySelectorAll(".nav-btn").forEach(btn => btn.classList.toggle("active", btn.dataset.view === name));
    }
    function scanText(text, path) {
      const out = [];
      const lines = text.split(/\\r?\\n/);
      lines.forEach((line, index) => {
        for (const rule of rules) {
          rule.regex.lastIndex = 0;
          let match;
          while ((match = rule.regex.exec(line)) !== null) {
            const secret = match[rule.group || 1] || match[0];
            if (rule.id === "password-assignment" && shouldSkipPasswordValue(secret)) continue;
            out.push({rule_id: rule.id, title: rule.title, severity: rule.severity, file_path: path, line_number: index + 1, secret: redact(secret), redacted: redact(secret), advice: adviceMap[rule.title] || ""});
          }
        }
        if (!secretContextRe.test(line)) return;
        for (const token of line.match(/[A-Za-z0-9_+/.-]{32,}/g) || []) {
          if (token.includes("/") || token.includes("\\\\") || token.includes(".")) continue;
          const leftSide = (line.split("=")[0] || "").toLowerCase();
          if (leftSide.includes(token.toLowerCase())) continue;
          if (entropy(token) >= 4.7 && !out.some(item => item.file_path === path && item.line_number === index + 1 && item.redacted === redact(token))) {
            out.push({rule_id:"high-entropy-token", title:"High entropy token", severity:"LOW", file_path:path, line_number:index+1, secret:redact(token), redacted:redact(token), advice:adviceMap["High entropy token"]});
          }
        }
      });
      return out;
    }
    function selectedFolderLabel(files) {
      const firstPath = files.find(file => file.webkitRelativePath)?.webkitRelativePath || "";
      const root = firstPath.split(/[\\/]/)[0];
      return root || "浏览器选择的文件夹";
    }
    async function scanSelectedFiles() {
      if (!selectedFiles.length) {
        document.getElementById("terminalOutput").textContent = "请先选择或拖拽一个项目文件夹。";
        setProgress(0, "等待扫描", "请先选择或拖拽一个项目文件夹。");
        return;
      }
      await ensureAiPrompted("图形化扫描");
      const textExtensions = /\\.(env|txt|md|py|js|ts|tsx|jsx|json|ya?ml|toml|ini|cfg|conf|properties|dockerfile|sh|ps1|java|go|rs|php|rb|cs|cpp|c|h|html|css)$/i;
      const results = [];
      let scanned = 0;
      let processed = 0;
      const folderLabel = selectedFolderLabel(selectedFiles);
      const candidates = selectedFiles.filter(file => {
        const name = file.webkitRelativePath || file.name;
        return file.size <= 1024 * 1024 && (textExtensions.test(name) || name.toLowerCase().includes("dockerfile"));
      });
      const skipped = selectedFiles.length - candidates.length;
      if (!candidates.length) {
        findings = [];
        render();
        setProgress(100, "扫描完成", `已选择 ${selectedFiles.length} 个文件，可扫描 0 个文本文件，跳过 ${skipped} 个文件。`);
        document.getElementById("terminalOutput").textContent = "没有可扫描的文本文件。";
        return;
      }
      setProgress(0, "正在扫描", `已选择 ${selectedFiles.length} 个文件，可扫描 ${candidates.length} 个文本文件，跳过 ${skipped} 个文件。`);
      document.getElementById("scanButton").disabled = true;
      document.getElementById("scanButton").textContent = "扫描中...";
      await nextFrame();
      for (const file of candidates) {
        const name = file.webkitRelativePath || file.name;
        try {
          results.push(...scanText(await file.text(), name));
          scanned += 1;
        } catch (_) {}
        processed += 1;
        if (processed % 25 === 0 || processed === candidates.length) {
          setProgress((processed / candidates.length) * 100, "正在扫描", `已扫描 ${processed} / ${candidates.length} 个可扫描文件，跳过 ${skipped} 个文件，发现 ${results.length} 个疑似风险。`);
          await nextFrame();
        }
      }
      findings = results;
      applyScanResult(`${folderLabel}（扫描 ${scanned} 个文本文件）`, findings);
      switchView("report");
      document.getElementById("scanButton").disabled = false;
      document.getElementById("scanButton").textContent = "确认扫描";
      setProgress(100, "扫描完成", `已扫描 ${processed} / ${candidates.length} 个可扫描文件，跳过 ${skipped} 个文件，发现 ${findings.length} 个疑似风险。`);
      document.getElementById("terminalOutput").textContent = `扫描完成：发现 ${findings.length} 个疑似风险。`;
    }
    async function rescanCurrentDirectory() {
      const button = document.getElementById("rescanButton");
      const status = document.getElementById("rescanStatus");
      button.disabled = true;
      button.textContent = "扫描中...";
      status.textContent = "正在创建重扫任务。";
      document.getElementById("rescanProgressFill").style.width = "0%";
      document.getElementById("rescanPercent").textContent = "0%";
      document.getElementById("rescanProgressText").textContent = "准备扫描";
      try {
        const startResponse = await fetch("/api/rescan-current", {method: "POST"});
        const startData = await startResponse.json();
        if (!startData.ok) throw new Error(startData.error || "无法开始重扫。");
        while (true) {
          await new Promise(resolve => setTimeout(resolve, 450));
          const statusResponse = await fetch("/api/rescan-status", {
            method: "POST",
            headers: {"Content-Type": "application/json"},
            body: JSON.stringify({job_id: startData.job_id})
          });
          const job = await statusResponse.json();
          if (!job.ok) throw new Error(job.error || "重扫失败。");
          const percent = Math.max(0, Math.min(100, Math.round(job.progress || 0)));
          document.getElementById("rescanProgressFill").style.width = `${percent}%`;
          document.getElementById("rescanPercent").textContent = `${percent}%`;
          document.getElementById("rescanProgressText").textContent = job.done ? "扫描完成" : "正在扫描";
          status.textContent = `已处理 ${job.processed || 0} / ${job.total || 0} 个路径，跳过 ${job.skipped || 0} 个路径。`;
          if (job.done) {
            applyScanResult(job.target || initialData.target || "当前目录", job.findings || []);
            status.textContent = `扫描完成，发现 ${(job.findings || []).length} 个疑似风险。可以刷新当前页面查看最新静态报告。`;
            break;
          }
        }
      } catch (error) {
        status.textContent = `重扫失败：${error.message || error}`;
      } finally {
        button.disabled = false;
        button.textContent = "重新扫描当前目录";
      }
    }
    async function collectEntries(entry, files) {
      if (entry.isFile) {
        await new Promise(resolve => entry.file(file => { files.push(file); resolve(); }, resolve));
      } else if (entry.isDirectory) {
        const reader = entry.createReader();
        const entries = await new Promise(resolve => reader.readEntries(resolve));
        for (const child of entries) await collectEntries(child, files);
      }
    }
    document.querySelectorAll(".nav-btn").forEach(btn => btn.addEventListener("click", () => switchView(btn.dataset.view)));
    const folderInput = document.getElementById("folderInput");
    const dropzone = document.getElementById("dropzone");
    folderInput.addEventListener("change", () => {
      selectedFiles = Array.from(folderInput.files || []);
      document.getElementById("dropText").textContent = `已选择 ${selectedFiles.length} 个文件，点击“确认扫描”后会自动过滤可扫描文本文件。`;
      setProgress(0, "等待扫描", `已选择 ${selectedFiles.length} 个文件，尚未开始过滤。`);
    });
    dropzone.addEventListener("dragover", event => { event.preventDefault(); dropzone.classList.add("dragover"); });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", async event => {
      event.preventDefault();
      dropzone.classList.remove("dragover");
      const files = [];
      for (const item of Array.from(event.dataTransfer.items || [])) {
        const entry = item.webkitGetAsEntry && item.webkitGetAsEntry();
        if (entry) await collectEntries(entry, files);
      }
      selectedFiles = files.length ? files : Array.from(event.dataTransfer.files || []);
      document.getElementById("dropText").textContent = `已拖入 ${selectedFiles.length} 个文件，点击“确认扫描”后会自动过滤可扫描文本文件。`;
      setProgress(0, "等待扫描", `已拖入 ${selectedFiles.length} 个文件，尚未开始过滤。`);
    });
    document.getElementById("scanButton").addEventListener("click", scanSelectedFiles);
    document.getElementById("rescanButton").addEventListener("click", rescanCurrentDirectory);
    document.getElementById("openTerminalButton").addEventListener("click", openTerminal);
    document.getElementById("aiButton").addEventListener("click", requestAiRemediation);
    document.getElementById("logModalClose").addEventListener("click", closeScanLogModal);
    document.getElementById("logModal").addEventListener("click", event => { if (event.target.id === "logModal") closeScanLogModal(); });
    render();
    saveInitialScanLog();
    renderScanLogs();
  </script>
</body>
</html>
"""


def write_static_site(findings: list[Finding], output_dir: Path, target: str, stats: ScanStats | None = None) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    counts = Counter(finding.severity for finding in findings)
    risk_label = "安全" if not findings else "严重" if counts["CRITICAL"] else "高危" if counts["HIGH"] else "中危" if counts["MEDIUM"] else "低危"
    payload = {
        "target": target,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "risk": risk_label,
        "stats": (stats or ScanStats()).to_dict(),
        "findings": [finding.to_dict() for finding in sorted_findings(findings)],
    }
    payload_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    document = SITE_TEMPLATE.replace("__INITIAL_DATA__", payload_json).replace("__TARGET__", html.escape(target))
    index_path = output_dir / "index.html"
    index_path.write_text(document, encoding="utf-8")
    write_json_report(findings, output_dir / "report.json", stats)
    return index_path
