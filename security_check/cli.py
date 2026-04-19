from __future__ import annotations

import json
import sys

import click

from .check_model import Category, CheckResult
from .checks import system, encryption, firewall, malware, updates, network, hardware, user_security, privacy
from .diff import load_previous, print_diff, save_results
from .output import print_category, print_header, print_summary
from .runner import Context
from .scoring import Score


def gather_system_info() -> str:
    from .runner import run_command

    try:
        model = run_command("sysctl", ["-n", "hw.model"]).strip()
    except RuntimeError:
        model = ""

    try:
        chip = run_command("sysctl", ["-n", "machdep.cpu.brand_string"]).strip()
    except RuntimeError:
        chip = ""

    try:
        os_version = run_command("sw_vers", ["-productVersion"]).strip()
    except RuntimeError:
        os_version = ""

    try:
        os_name = run_command("sw_vers", ["-productName"]).strip()
    except RuntimeError:
        os_name = ""

    if not model:
        return ""

    return f"{model} ({chip}) -- {os_name} {os_version}"


def run_all_checks(ctx: Context, hw_output: str) -> list[CheckResult]:
    results: list[CheckResult] = []
    results.extend(system.run_checks(hw_output))
    results.extend(encryption.run_checks())
    results.extend(firewall.run_checks())
    results.extend(malware.run_checks())
    results.extend(updates.run_checks())
    results.extend(network.run_checks(ctx))
    results.extend(hardware.run_checks(hw_output))
    results.extend(user_security.run_checks())
    results.extend(privacy.run_checks())
    return results


def apply_filter(results: list[CheckResult], filter_str: str | None) -> list[CheckResult]:
    if filter_str is None:
        return results
    return [r for r in results if r.category.matches_filter(filter_str)]


@click.command()
@click.option("--json", "as_json", is_flag=True, help="Output results as JSON")
@click.option("-v", "--verbose", is_flag=True, help="Show detailed information for each check")
@click.option("--category", "category", default=None, help="Run only checks in a specific category")
@click.option("--list", "list_only", is_flag=True, help="List all available checks without running them")
@click.option("--diff", is_flag=True, help="Show changes since last run")
def main(as_json: bool, verbose: bool, category: str | None, list_only: bool, diff: bool) -> None:
    ctx = Context.detect()

    if not as_json and not list_only:
        print_header(gather_system_info())

    hw_output = ""
    try:
        from .runner import run_command
        hw_output = run_command("system_profiler", ["SPHardwareDataType"])
    except RuntimeError:
        pass

    if list_only:
        click.echo("Available checks:\n")
        results = run_all_checks(ctx, hw_output)
        for cat in Category.all():
            count = sum(1 for r in results if r.category == cat)
            click.echo(f"  {cat.label()} ({count} checks)")
        return

    cat_filter = category.lower().replace(" ", "_") if category else None
    previous = load_previous() if diff else None

    if as_json:
        results = run_all_checks(ctx, hw_output)
        results = apply_filter(results, cat_filter)
        save_results(results)
        summary_data = _json_summary(results)
        report = {
            "system_info": gather_system_info(),
            "checks": [
                {
                    "category": r.category.value,
                    "name": r.name,
                    "status": r.status.value,
                    "message": r.message,
                    "detail": r.detail,
                    "fix_hint": r.fix_hint,
                }
                for r in results
            ],
            "summary": summary_data,
        }
        click.echo(json.dumps(report, indent=2))
        return

    results: list[CheckResult] = []
    check_batches = [
        system.run_checks(hw_output),
        encryption.run_checks(),
        firewall.run_checks(),
        malware.run_checks(),
        updates.run_checks(),
        network.run_checks(ctx),
        hardware.run_checks(hw_output),
        user_security.run_checks(),
        privacy.run_checks(),
    ]

    for batch in check_batches:
        filtered = apply_filter(batch, cat_filter)
        print_category(filtered, verbose)
        results.extend(filtered)

    print_summary(results, ctx.is_root)

    if previous is not None:
        print_diff(results, previous)

    save_results(results)


def _json_summary(results: list[CheckResult]) -> dict:
    from .check_model import count_by_status

    score = Score.from_results(results)
    passed, warned, failed, skipped = count_by_status(results)
    return {
        "passed": passed,
        "warnings": warned,
        "failures": failed,
        "skipped": skipped,
        "score_pct": score.percentage(),
        "grade": score.grade(),
    }


if __name__ == "__main__":
    main()
