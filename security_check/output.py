from __future__ import annotations

import sys

from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from .check_model import Category, CheckResult, Status, count_by_status
from .scoring import Score


def _color_status(status: Status) -> str:
    return {"pass": "green", "warn": "yellow", "fail": "red", "skip": "dim"}.get(status.value, "white")


def _bold_status(status: Status) -> bool:
    return status in (Status.pass_status, Status.warn, Status.fail)


def print_header(system_info: str) -> None:
    console = Console()
    console.print()
    console.print(f"  [bold cyan]macOS Security Audit[/bold cyan]")
    if system_info:
        console.print(f"  [dim]{system_info}[/dim]")
    console.print()


def print_category(checks: list[CheckResult], verbose: bool) -> None:
    if not checks:
        return

    console = Console()
    console.print(f"  [bold white]{checks[0].category.label()}[/bold white]")
    console.print()

    for check in checks:
        status_str = f" {check.status.value.upper():4} "
        style = _color_status(check.status)
        if _bold_status(check.status):
            console.print(f"  [{style} bold]{status_str}[/{style} bold]  {check.name:<34}  {check.message}")
        else:
            console.print(f"  [{style}]{status_str}[/{style}]  {check.name:<34}  {check.message}")

        if verbose and check.detail:
            console.print(f"        [dim]{check.detail}[/dim]")

        if check.status in (Status.warn, Status.fail) and check.fix_hint:
            console.print(f"        [dim]Hint: {check.fix_hint}[/dim]")

    console.print()


def print_summary(results: list[CheckResult], is_root: bool) -> None:
    passed, warned, failed, skipped = count_by_status(results)
    score = Score.from_results(results)
    pct = score.percentage()

    console = Console()
    console.print(f"  [bold white]Summary[/bold white]")
    console.print()
    console.print(
        f"  [bold green]{passed}[/bold green] passed  "
        f"[bold yellow]{warned}[/bold yellow] warnings  "
        f"[bold red]{failed}[/bold red] failures  "
        f"[dim]{skipped} skipped"
    )
    console.print()

    score_line = f"  Score: {pct}% ({score.grade()}) -- {score.earned}/{score.possible} points"
    style = "green" if pct >= 90 else ("yellow" if pct >= 70 else "red")
    console.print(f"  [{style} bold]{score_line}[/{style} bold]")

    if not is_root and skipped > 0:
        console.print()
        console.print(f"  [dim]Run with sudo for complete results: sudo security-check[/dim]")

    console.print()
