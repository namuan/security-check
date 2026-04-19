from __future__ import annotations

from ..check_model import Category, CheckResult
from ..runner import run_command, run_defaults_read

SW_UPDATE_DOMAIN = "/Library/Preferences/com.apple.SoftwareUpdate"


def run_checks() -> list[CheckResult]:
    return [
        check_defaults_bool("AutomaticCheckEnabled", "Auto-Check Updates", "Automatic update check"),
        check_defaults_bool("AutomaticDownload", "Auto-Download Updates", "Automatic download"),
        check_defaults_bool("AutomaticallyInstallMacOSUpdates", "Auto-Install macOS Updates", "Automatic macOS install"),
        check_defaults_bool("CriticalUpdateInstall", "Critical Update Install", "Critical/security updates auto-install"),
        check_pending_updates(),
    ]


def check_defaults_bool(key: str, check_name: str, label: str) -> CheckResult:
    try:
        output = run_defaults_read(SW_UPDATE_DOMAIN, key)
        if output.strip() == "1":
            return CheckResult.pass_(Category.software_updates, check_name, f"{label} is enabled").with_weight(5)
        return (
            CheckResult.warn(Category.software_updates, check_name, f"{label} is disabled")
            .with_weight(5)
            .with_fix_hint("Enable in System Settings > General > Software Update > Automatic Updates")
        )
    except RuntimeError:
        return (
            CheckResult.warn(Category.software_updates, check_name, f"{label} is disabled")
            .with_weight(5)
            .with_fix_hint("Enable in System Settings > General > Software Update > Automatic Updates")
        )


def check_pending_updates() -> CheckResult:
    try:
        output = run_command("softwareupdate", ["--list"], timeout=30)
    except RuntimeError as e:
        return CheckResult.skip(Category.software_updates, "Pending Updates", f"Could not check: {str(e)[:60]}")

    if "No new software available" in output:
        return CheckResult.pass_(Category.software_updates, "Pending Updates", "No pending updates").with_weight(5)

    update_count = sum(1 for line in output.splitlines() if line.strip().startswith("*"))
    if update_count > 0:
        return (
            CheckResult.warn(Category.software_updates, "Pending Updates", f"{update_count} update(s) available")
            .with_weight(5)
            .with_fix_hint("Run: softwareupdate --install --all")
        )
    return CheckResult.pass_(Category.software_updates, "Pending Updates", "No pending updates").with_weight(5)
