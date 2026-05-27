from __future__ import annotations

import getpass
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import typer
from rich.console import Console

from .git import cloned_repository, looks_like_git_url
from .models import ScanStats
from .reporters import print_filtered_terminal_report, print_terminal_report, write_html_report, write_json_report, write_static_site
from .scanner import scan_directory_with_stats
from .server import create_server

app = typer.Typer(help="Scan projects for leaked secrets, tokens, and private keys.")
console = Console()

BANNER = r"""
 ____                      _           ____                                 
/ ___|  ___  ___ _ __ ___| |_ ___    / ___|  ___ __ _ _ __  _ __   ___ _ __
\___ \ / _ \/ __| '__/ _ \ __/ __|___\___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 ___) |  __/ (__| | |  __/ |_\__ \___|___) | (_| (_| | | | | | | |  __/ |   
|____/ \___|\___|_|  \___|\__|___/   |____/ \___\__,_|_| |_|_| |_|\___|_|   
"""


def print_banner() -> None:
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print("[bold]Secrets-Scanner v0.1.0[/bold]\n")


def local_service_has_deepseek(host: str, port: int) -> bool:
    try:
        request = urllib.request.Request(f"http://{host}:{port}/api/ai-status", method="POST")
        with urllib.request.urlopen(request, timeout=1.5) as response:
            payload = json.loads(response.read().decode("utf-8"))
            return bool(payload.get("ok") and payload.get("configured"))
    except (OSError, urllib.error.URLError, json.JSONDecodeError):
        return False


def serve_static_site(
    directory: Path,
    host: str,
    port: int,
    terminal_dir: Path,
    current_target_dir: Path | None,
    extra_ignores: set[str],
) -> None:
    try:
        server = create_server(directory, host, port, terminal_dir, current_target_dir, extra_ignores)
    except OSError as exc:
        if local_service_has_deepseek(host, port):
            console.print(f"[yellow]Local console is already running at http://{host}:{port}/. Static files were refreshed.[/yellow]")
            console.print("[dim]Using the existing running service, including its DeepSeek connection.[/dim]")
            return
        raise exc

    console.print(f"[green]Serving local console:[/green] http://{host}:{port}/")
    console.print("[dim]AI endpoint: POST /api/ai-remediation. Set DEEPSEEK_API_KEY to enable it.[/dim]")
    console.print("[dim]Press Ctrl+C to stop the server.[/dim]")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("\n[yellow]Server stopped.[/yellow]")
    finally:
        server.server_close()


def interactive_filter_loop(findings: list) -> None:
    if not findings or not sys.stdin.isatty():
        return
    console.print("\n[cyan]Type high / medium / low / critical to filter findings. Type all to show everything, or exit to quit.[/cyan]")
    aliases = {"cratical": "CRITICAL", "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}
    while True:
        command = input("Secrets-Scanner> ").strip().lower()
        if command in {"", "exit", "quit", "q"}:
            break
        if command == "all":
            print_terminal_report(findings)
            continue
        severity = aliases.get(command)
        if severity:
            print_filtered_terminal_report(findings, severity)
        else:
            console.print("[yellow]Unknown command. Available: high, medium, low, critical, all, exit[/yellow]")


def maybe_configure_deepseek(host: str, port: int) -> bool:
    if local_service_has_deepseek(host, port):
        console.print("[green]DeepSeek is already connected in the running local service. Skipping API key prompt.[/green]")
        return False

    if os.getenv("DEEPSEEK_API_KEY") or not sys.stdin.isatty():
        return False

    answer = input("Use DeepSeek API to assist remediation analysis? [y/N]: ").strip().lower()
    if answer not in {"y", "yes"}:
        return False

    api_key = getpass.getpass("Enter DeepSeek API key (hidden, used only for this run): ").strip()
    if not api_key:
        console.print("[yellow]No API key entered. DeepSeek assistance is disabled.[/yellow]")
        return False

    os.environ["DEEPSEEK_API_KEY"] = api_key
    console.print("[green]DeepSeek API key loaded for this process only. It was not written to disk.[/green]")
    return True


def run_scan(target: str, ignore: list[str]) -> tuple[list, ScanStats]:
    if looks_like_git_url(target):
        console.print(f"[cyan]Cloning repository:[/cyan] {target}")
        with cloned_repository(target) as repo_path:
            return scan_directory_with_stats(repo_path, set(ignore))

    path = Path(target)
    if not path.exists():
        raise typer.BadParameter(f"Target does not exist: {target}")
    if not path.is_dir():
        raise typer.BadParameter("Target must be a directory or Git repository URL.")
    return scan_directory_with_stats(path, set(ignore))


@app.command()
def scan(
    target: str = typer.Argument(..., help="Local directory or GitHub repository URL to scan."),
    json_report: Path | None = typer.Option(None, "--json", help="Write a JSON report."),
    html_report: Path | None = typer.Option(None, "--html", help="Write an HTML report."),
    site: Path | None = typer.Option(None, "--site", help="Write a deployable static report site to this directory."),
    serve: bool = typer.Option(False, "--serve", help="Serve the static report site locally after scanning."),
    host: str = typer.Option("127.0.0.1", "--host", help="Local host for --serve."),
    port: int = typer.Option(8181, "--port", help="Local port for --serve."),
    interactive: bool = typer.Option(False, "--interactive", help="Filter findings interactively after scanning."),
    ai_prompt: bool = typer.Option(True, "--ai-prompt/--no-ai-prompt", help="Ask for a one-time DeepSeek API key before serving."),
    ignore: list[str] = typer.Option([], "--ignore", "-i", help="Directory name to ignore. Can be repeated."),
    fail_on: str = typer.Option("HIGH", help="Exit with code 1 when this severity or higher is found."),
) -> None:
    print_banner()
    if serve and site is None:
        site = Path("secrets-scanner-site")

    findings, stats = run_scan(target, ignore)
    if serve and ai_prompt and maybe_configure_deepseek(host, port):
        console.print("[cyan]Rescanning target with DeepSeek assistance enabled for the local console...[/cyan]")
        findings, stats = run_scan(target, ignore)

    print_terminal_report(findings)

    if json_report:
        write_json_report(findings, json_report, stats)
        console.print(f"[green]JSON report written:[/green] {json_report}")
    if html_report:
        write_html_report(findings, html_report)
        console.print(f"[green]HTML report written:[/green] {html_report}")
    if site:
        index_path = write_static_site(findings, site, target, stats)
        console.print(f"[green]Static site written:[/green] {index_path}")
    if interactive:
        interactive_filter_loop(findings)
    if serve:
        if site is None:
            raise typer.BadParameter("--serve requires --site or an automatically generated site directory.")
        target_path = Path(target).resolve() if Path(target).exists() and Path(target).is_dir() else None
        serve_static_site(site, host, port, Path.cwd(), target_path, set(ignore))

    ranks = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    threshold = ranks.get(fail_on.upper(), 3)
    if any(ranks.get(finding.severity, 0) >= threshold for finding in findings):
        raise typer.Exit(code=1)


def main() -> None:
    app()


if __name__ == "__main__":
    main()
