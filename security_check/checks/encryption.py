from __future__ import annotations

from ..check_model import Category, CheckResult
from ..runner import run_command


def run_checks() -> list[CheckResult]:
    return [check_filevault()]


def check_filevault() -> CheckResult:
    try:
        output = run_command("fdesetup", ["status"])
        if "On" in output:
            return CheckResult.pass_(Category.encryption, "FileVault", "Disk encryption is on").with_weight(10)
        return (
            CheckResult.fail(Category.encryption, "FileVault", "Disk encryption is off")
            .with_weight(10)
            .with_fix_hint("Enable in System Settings > Privacy & Security > FileVault")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.encryption, "FileVault", f"Could not check: {e}")
