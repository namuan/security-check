from __future__ import annotations

from ..check_model import Category, CheckResult
from ..runner import run_command

SOCKETFILTERFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"


def run_checks() -> list[CheckResult]:
    return [check_firewall(), check_stealth_mode(), check_logging()]


def check_firewall() -> CheckResult:
    try:
        output = run_command(SOCKETFILTERFW, ["--getglobalstate"])
        if "enabled" in output or "State = 1" in output:
            return CheckResult.pass_(Category.firewall, "Firewall", "Firewall is enabled").with_weight(10)
        return (
            CheckResult.fail(Category.firewall, "Firewall", "Firewall is disabled")
            .with_weight(10)
            .with_fix_hint("Enable in System Settings > Network > Firewall")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.firewall, "Firewall", f"Could not check: {e}")


def check_stealth_mode() -> CheckResult:
    try:
        output = run_command(SOCKETFILTERFW, ["--getstealthmode"])
        if "enabled" in output:
            return CheckResult.pass_(Category.firewall, "Stealth Mode", "Stealth mode is enabled").with_weight(3)
        return (
            CheckResult.warn(Category.firewall, "Stealth Mode", "Stealth mode is disabled")
            .with_weight(3)
            .with_fix_hint("Run: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.firewall, "Stealth Mode", f"Could not check: {e}")


def check_logging() -> CheckResult:
    try:
        output = run_command(SOCKETFILTERFW, ["--getloggingmode"])
        if "enabled" in output or "Log mode is on" in output:
            return CheckResult.pass_(Category.firewall, "Firewall Logging", "Logging is enabled").with_weight(3)
        return (
            CheckResult.warn(Category.firewall, "Firewall Logging", "Logging is disabled")
            .with_weight(3)
            .with_fix_hint("Run: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setloggingmode on")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.firewall, "Firewall Logging", f"Could not check: {e}")
