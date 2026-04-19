from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

from .check_model import CheckResult, Status
from .output import _color_status


def _state_dir() -> Path:
    home = os.environ.get("HOME", "/tmp")
    return Path(home) / ".security-check"


def _state_file() -> Path:
    return _state_dir() / "last.json"


def save_results(results: list[CheckResult]) -> None:
    try:
        state_dir = _state_dir()
        state_dir.mkdir(parents=True, exist_ok=True)
        data = [
            {
                "category": r.category.value,
                "name": r.name,
                "status": r.status.value,
                "message": r.message,
                "detail": r.detail,
                "fix_hint": r.fix_hint,
                "weight": r.weight,
            }
            for r in results
        ]
        with open(_state_file(), "w") as f:
            json.dump(data, f)
    except OSError:
        pass


def load_previous() -> Optional[list[CheckResult]]:
    state_file = _state_file()
    try:
        if not state_file.exists():
            return None
        with open(state_file) as f:
            data = json.load(f)
        from .check_model import Category
        results = []
        for item in data:
            r = CheckResult(
                category=Category(item["category"]),
                status=Status(item["status"]),
                name=item["name"],
                message=item["message"],
                detail=item.get("detail"),
                fix_hint=item.get("fix_hint"),
                weight=item.get("weight", 5),
            )
            results.append(r)
        return results
    except (OSError, json.JSONDecodeError, KeyError):
        return None


def print_diff(current: list[CheckResult], previous: list[CheckResult]) -> None:
    from rich.console import Console
    from rich.text import Text

    console = Console()
    prev_map = {r.name: r.status for r in previous}

    changes: list[str] = []
    new_checks: list[str] = []

    for check in current:
        if check.status == Status.skip:
            continue
        prev_status = prev_map.get(check.name)
        if prev_status is not None and prev_status != check.status:
            arrow = f"  {check.name} {_color_status(prev_status)} -> {_color_status(check.status)}"
            changes.append(arrow)
        elif prev_status is None:
            new_checks.append(check.name)

    if not changes and not new_checks:
        console.print(f"  [dim]No changes since last run.[/dim]")
        console.print()
        return

    console.print(f"  [bold white]Changes since last run:[/bold white]")
    console.print()
    for change in changes:
        console.print(change)
    for name in new_checks:
        console.print(f"  [bold cyan]NEW[/bold cyan] {name}")
    console.print()
