from __future__ import annotations

import time
from pathlib import Path

from ..check_model import Category, CheckResult
from ..runner import extract_field, run_command


def run_checks(hw_output: str) -> list[CheckResult]:
    return [
        check_system_info(hw_output),
        check_activation_lock(hw_output),
        check_time_machine(),
        check_backup_recency(),
    ]


def check_system_info(hw_output: str) -> CheckResult:
    model = extract_field(hw_output, "Model Name") or "Unknown"
    chip = extract_field(hw_output, "Chip") or extract_field(hw_output, "Processor Name") or "Unknown"
    memory = extract_field(hw_output, "Memory") or "Unknown"
    serial_raw = extract_field(hw_output, "Serial Number")
    if serial_raw and len(serial_raw) > 4:
        serial = "..." + serial_raw[-4:]
    else:
        serial = serial_raw or "Unknown"

    return CheckResult.pass_(Category.hardware, "System Info", f"{model}, {chip}, {memory}, Serial {serial}").with_weight(0)


def check_activation_lock(hw_output: str) -> CheckResult:
    value = extract_field(hw_output, "Activation Lock Status")
    if value is not None:
        if "Enabled" in value:
            return CheckResult.pass_(Category.hardware, "Activation Lock", "Activation Lock is enabled").with_weight(5)
        return (
            CheckResult.warn(Category.hardware, "Activation Lock", "Activation Lock is disabled")
            .with_weight(5)
            .with_fix_hint("Enable Find My Mac in System Settings > Apple ID > iCloud > Find My Mac")
        )
    return CheckResult.skip(Category.hardware, "Activation Lock", "Could not determine Activation Lock status")


def check_time_machine() -> CheckResult:
    try:
        output = run_command("tmutil", ["destinationinfo"])
    except RuntimeError:
        return CheckResult.skip(Category.hardware, "Time Machine", "Could not determine Time Machine status")

    if "No destinations configured" in output:
        return (
            CheckResult.warn(Category.hardware, "Time Machine", "No backup destination configured")
            .with_weight(5)
            .with_fix_hint("Enable Time Machine in System Settings > General > Time Machine")
        )

    name_line = next((l for l in output.splitlines() if "Name" in l), None)
    if name_line:
        dest = name_line.split(":", 1)[-1].strip() if ":" in name_line else "configured"
        return CheckResult.pass_(Category.hardware, "Time Machine", f"Backup destination: {dest}").with_weight(5)

    return CheckResult.skip(Category.hardware, "Time Machine", "Could not determine Time Machine status")


def check_backup_recency() -> CheckResult:
    try:
        output = run_command("tmutil", ["latestbackup"])
    except RuntimeError:
        return CheckResult.skip(Category.hardware, "Backup Recency", "No backups found or Time Machine not configured")

    path = output.strip()
    if not path.startswith("/"):
        return (
            CheckResult.warn(Category.hardware, "Backup Recency", f"Backup error: {path[:80]}")
            .with_weight(5)
            .with_fix_hint("Check Time Machine backup destination connectivity")
        )

    try:
        modified = Path(path).stat().st_mtime
        days = int((time.time() - modified) / 86400)
    except OSError:
        basename = path.rsplit("/", 1)[-1] if "/" in path else path
        return CheckResult.pass_(Category.hardware, "Backup Recency", f"Last backup: {basename}").with_weight(5)

    if days <= 7:
        return CheckResult.pass_(Category.hardware, "Backup Recency", f"Last backup: {days} day(s) ago").with_weight(5)
    if days <= 30:
        return (
            CheckResult.warn(Category.hardware, "Backup Recency", f"Last backup: {days} days ago")
            .with_weight(5)
            .with_fix_hint("Run a Time Machine backup soon")
        )
    return (
        CheckResult.warn(Category.hardware, "Backup Recency", f"Last backup: {days} days ago (stale)")
        .with_weight(5)
        .with_fix_hint("Run a Time Machine backup immediately")
    )
