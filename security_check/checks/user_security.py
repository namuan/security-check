from __future__ import annotations

from ..check_model import Category, CheckResult
from ..runner import run_command, run_defaults_read


def run_checks() -> list[CheckResult]:
    return [
        check_screen_lock(),
        check_screensaver_password(),
        check_guest_account(),
        check_auto_login(),
        check_mdm_enrollment(),
    ]


def check_screen_lock() -> CheckResult:
    try:
        output = run_command("sysadminctl", ["-screenLock", "status"])
        if "screenLock is off" in output:
            return CheckResult.warn(Category.user_security, "Screen Lock", "Screen lock is disabled").with_weight(5).with_fix_hint("Enable in System Settings > Lock Screen")
        if "immediate" in output:
            return CheckResult.pass_(Category.user_security, "Screen Lock", "Screen lock activates immediately").with_weight(5)
        return CheckResult.warn(Category.user_security, "Screen Lock", "Screen lock has a delay before activation").with_weight(5).with_fix_hint("Set to 'Immediately' in System Settings > Lock Screen")
    except RuntimeError:
        return CheckResult.skip(Category.user_security, "Screen Lock", "Could not determine screen lock status")


def check_screensaver_password() -> CheckResult:
    try:
        output = run_defaults_read("com.apple.screensaver", "askForPassword")
        if output.strip() == "1":
            return CheckResult.pass_(Category.user_security, "Screensaver Password", "Password required after screensaver").with_weight(5)
        return CheckResult.warn(Category.user_security, "Screensaver Password", "Screensaver password not configured").with_weight(5).with_fix_hint("Enable in System Settings > Lock Screen")
    except RuntimeError:
        return CheckResult.warn(Category.user_security, "Screensaver Password", "Screensaver password not configured").with_weight(5).with_fix_hint("Enable in System Settings > Lock Screen")


def check_guest_account() -> CheckResult:
    try:
        output = run_defaults_read("/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
        if output.strip() == "1":
            return CheckResult.warn(Category.user_security, "Guest Account", "Guest account is enabled").with_weight(5).with_fix_hint("Disable in System Settings > Users & Groups > Guest User")
        return CheckResult.pass_(Category.user_security, "Guest Account", "Guest account is disabled").with_weight(5)
    except RuntimeError:
        return CheckResult.pass_(Category.user_security, "Guest Account", "Guest account is disabled").with_weight(5)


def check_auto_login() -> CheckResult:
    try:
        output = run_defaults_read("/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
        if "does not exist" not in output:
            return (
                CheckResult.fail(Category.user_security, "Auto-Login", f"Auto-login is enabled for '{output.strip()}'")
                .with_weight(5)
                .with_fix_hint("Disable in System Settings > Users & Groups > Automatic Login")
            )
        return CheckResult.pass_(Category.user_security, "Auto-Login", "Auto-login is disabled").with_weight(5)
    except RuntimeError:
        return CheckResult.pass_(Category.user_security, "Auto-Login", "Auto-login is disabled").with_weight(5)


def check_mdm_enrollment() -> CheckResult:
    try:
        output = run_command("profiles", ["status", "-type", "enrollment"])
        mdm = "MDM enrollment: Yes" in output
        dep = "Enrolled via DEP: Yes" in output

        if mdm and dep:
            msg = "Enrolled via DEP with MDM"
        elif mdm:
            msg = "MDM enrolled (not via DEP)"
        elif dep:
            msg = "DEP enrolled (no MDM)"
        else:
            msg = "Not enrolled in MDM"

        return CheckResult.pass_(Category.user_security, "MDM Enrollment", msg).with_weight(0)
    except RuntimeError:
        return CheckResult.skip(Category.user_security, "MDM Enrollment", "Could not check enrollment status")
