from __future__ import annotations

from ..check_model import Category, CheckResult
from ..runner import extract_field, run_command


def run_checks(hw_output: str) -> list[CheckResult]:
    return [
        check_sip(),
        check_gatekeeper(),
        check_secure_boot(hw_output),
        check_custom_certificates(),
    ]


def check_sip() -> CheckResult:
    try:
        output = run_command("csrutil", ["status"])
        if "enabled" in output:
            return CheckResult.pass_(Category.system_protection, "System Integrity Protection", "SIP is enabled").with_weight(10)
        return (
            CheckResult.fail(Category.system_protection, "System Integrity Protection", "SIP is disabled")
            .with_weight(10)
            .with_fix_hint("Reboot into Recovery Mode and run: csrutil enable")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.system_protection, "System Integrity Protection", f"Could not check: {e}")


def check_gatekeeper() -> CheckResult:
    try:
        output = run_command("spctl", ["--status"])
        if "assessments enabled" in output:
            return CheckResult.pass_(Category.system_protection, "Gatekeeper", "Assessments enabled").with_weight(10)
        return (
            CheckResult.fail(Category.system_protection, "Gatekeeper", "Gatekeeper is disabled")
            .with_weight(10)
            .with_fix_hint("Run: sudo spctl --master-enable")
        )
    except RuntimeError as e:
        return CheckResult.skip(Category.system_protection, "Gatekeeper", f"Could not check: {e}")


def check_secure_boot(hw_output: str) -> CheckResult:
    value = extract_field(hw_output, "Secure Boot")
    if value is not None:
        if "Full" in value:
            return CheckResult.pass_(Category.system_protection, "Secure Boot", "Full Security mode").with_weight(8)
        return (
            CheckResult.warn(Category.system_protection, "Secure Boot", f"Secure Boot: {value}")
            .with_weight(8)
            .with_fix_hint("Set Full Security in Recovery Mode > Startup Security Utility")
        )
    return CheckResult.skip(Category.system_protection, "Secure Boot", "Not available (Intel Mac or could not determine)")


def check_custom_certificates() -> CheckResult:
    try:
        output = run_command("security", ["dump-trust-settings", "-d"])
        count = sum(1 for line in output.splitlines() if line.startswith("Cert "))
        if count == 0:
            return CheckResult.pass_(Category.system_protection, "Custom Certificates", "No user-added trust settings").with_weight(5)
        return (
            CheckResult.warn(Category.system_protection, "Custom Certificates", f"{count} custom certificate(s) in trust store")
            .with_weight(5)
            .with_fix_hint("Review custom CAs in Keychain Access > System > Certificates")
            .with_detail("Custom CAs could indicate corporate proxy or MITM configuration")
        )
    except RuntimeError as e:
        error_str = str(e)
        if "No Trust Settings" in error_str or "SecTrustSettings" in error_str:
            return CheckResult.pass_(Category.system_protection, "Custom Certificates", "No custom trust settings found").with_weight(5)
        return CheckResult.skip(Category.system_protection, "Custom Certificates", "Could not check trust store")
