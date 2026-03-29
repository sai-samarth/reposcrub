from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from reposcrub.config import ScanConfig
from reposcrub.models import InputType, OutputFormat
from reposcrub.scanner import ScanError, Scanner

app = typer.Typer(add_completion=False, help="Scan repos, files, and diffs for secrets and common PII.")
console = Console(width=160, force_terminal=False, color_system=None)


@app.callback()
def main() -> None:
    """reposcrub CLI."""


@app.command("scan")
def scan(
    target: Path = typer.Argument(..., exists=True, readable=True, resolve_path=True),
    format: OutputFormat = typer.Option(OutputFormat.TEXT, "--format", help="Output format."),
    input_type: InputType = typer.Option(InputType.AUTO, "--input-type", help="auto, file, directory, or diff."),
    include_hidden: bool = typer.Option(True, "--include-hidden/--exclude-hidden", help="Include hidden files while scanning directories."),
    include_pii: bool = typer.Option(True, help="Include simple PII heuristics."),
    max_file_bytes: int = typer.Option(200_000, help="Skip files larger than this many bytes."),
) -> None:
    """Scan a repo, directory, file, or diff text file."""
    try:
        config = ScanConfig(
            target=target,
            output_format=format,
            input_type=input_type,
            include_hidden=include_hidden,
            include_pii=include_pii,
            max_file_bytes=max_file_bytes,
        )
        report = Scanner(config).run()
    except ScanError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    if format == OutputFormat.JSON:
        print(json.dumps(report.model_dump(mode="json"), indent=2))
        return

    summary = f"Scanned {report.stats.files_scanned} file(s), found {report.finding_count} issue(s)."
    console.print(summary)
    if not report.findings:
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("kind")
    table.add_column("path")
    table.add_column("line")
    table.add_column("detector")
    table.add_column("severity")
    table.add_column("match")
    table.add_column("message")
    for finding in report.findings:
        table.add_row(
            finding.kind.value,
            finding.path,
            str(finding.line),
            finding.detector,
            finding.severity.value,
            finding.match,
            finding.message,
        )
    console.print(table)


if __name__ == "__main__":
    app()
