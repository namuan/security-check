from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from ..check_model import Category, CheckResult, truncate_list
from ..runner import run_command, run_defaults_read


def run_checks() -> list[CheckResult]:
    home = os.environ.get("HOME", "/tmp")

    return [
        check_airdrop(),
        list_plists(f"{home}/Library/LaunchAgents", "User Launch Agents", lambda _: True),
        list_plists("/Library/LaunchDaemons", "Third-Party Launch Daemons", lambda n: not n.startswith("com.apple.")),
        check_login_items(),
        check_analytics_sharing(),
        check_tcc(home, "Accessibility Access", "kTCCServiceAccessibility"),
        check_tcc(home, "Screen Recording", "kTCCServiceScreenCapture"),
        check_tcc(home, "Full Disk Access", "kTCCServiceSystemPolicyAllFiles"),
    ]


def check_airdrop() -> CheckResult:
    try:
        output = run_defaults_read("com.apple.sharingd", "DiscoverableMode")
        mode = output.strip()
        if mode in ("Off",):
            return CheckResult.pass_(Category.privacy, "AirDrop", "AirDrop is off").with_weight(3)
        if mode in ("Contacts Only", "ContactsOnly"):
            return CheckResult.pass_(Category.privacy, "AirDrop", "AirDrop set to Contacts Only").with_weight(3)
        if mode == "Everyone":
            return CheckResult.warn(Category.privacy, "AirDrop", "AirDrop is set to Everyone").with_weight(3).with_fix_hint("Set to 'Contacts Only' in Control Center or System Settings")
        # Non-numeric or unexpected values that contain errors
        if "defaults[" in mode or "Error" in mode:
            return CheckResult.pass_(Category.privacy, "AirDrop", "AirDrop using default settings").with_weight(3)
        return CheckResult.pass_(Category.privacy, "AirDrop", f"AirDrop mode: {mode}").with_weight(3)
    except RuntimeError:
        return CheckResult.pass_(Category.privacy, "AirDrop", "AirDrop using default settings").with_weight(3)


def list_plists(dir_path: str, name: str, filter_fn: Callable[[str], bool]) -> CheckResult:
    dir_path_obj = Path(dir_path)
    if not dir_path_obj.exists():
        return CheckResult.pass_(Category.privacy, name, f"No {name} directory").with_weight(0)

    try:
        entries = [
            e.name for e in dir_path_obj.iterdir()
            if e.suffix == ".plist" and filter_fn(e.name)
        ]
    except OSError:
        return CheckResult.skip(Category.privacy, name, f"Could not read {name} directory")

    if not entries:
        return CheckResult.pass_(Category.privacy, name, f"No {name} found").with_weight(0)

    return (
        CheckResult.pass_(Category.privacy, name, f"{len(entries)} item(s): {truncate_list(entries, 5)}")
        .with_weight(0)
        .with_detail("Review these for any unexpected or suspicious entries")
    )


def check_login_items() -> CheckResult:
    try:
        output = run_command("osascript", ["-e", "tell application \"System Events\" to get the name of every login item"])
        items = [s.strip() for s in output.strip().split(", ") if s.strip()]
        if not items:
            return CheckResult.pass_(Category.privacy, "Login Items", "No login items configured").with_weight(0)
        return (
            CheckResult.pass_(Category.privacy, "Login Items", f"{len(items)} item(s): {truncate_list(items, 5)}")
            .with_weight(0)
            .with_detail("Review these for any unexpected applications")
        )
    except RuntimeError:
        return CheckResult.skip(Category.privacy, "Login Items", "Could not query login items")


def check_analytics_sharing() -> CheckResult:
    try:
        output = run_command("defaults", ["read", "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist", "AutoSubmit"])
        if output.strip() == "0":
            return CheckResult.pass_(Category.privacy, "Analytics Sharing", "Diagnostic data sharing is disabled").with_weight(3)
        return CheckResult.warn(Category.privacy, "Analytics Sharing", "Diagnostic data sharing is enabled").with_weight(3).with_fix_hint("Disable in System Settings > Privacy & Security > Analytics & Improvements")
    except RuntimeError:
        return CheckResult.skip(Category.privacy, "Analytics Sharing", "Could not determine analytics sharing status")


def check_tcc(home: str, name: str, service: str) -> CheckResult:
    user_db = f"{home}/Library/Application Support/com.apple.TCC/TCC.db"
    query = f"SELECT client FROM access WHERE service='{service}' AND auth_value=2;"

    try:
        output = run_command("sqlite3", [user_db, query])
        # sqlite3 writes errors to stdout when it can't open the DB
        if "Error:" in output or "unable to open" in output or "authorization denied" in output:
            return CheckResult.skip(Category.privacy, name, "TCC database not accessible (requires Full Disk Access)")
    except RuntimeError as e:
        error_str = str(e)
        if "Error:" in error_str or "authorization denied" in error_str:
            return CheckResult.skip(Category.privacy, name, "TCC database not accessible (requires Full Disk Access)")
        return CheckResult.skip(Category.privacy, name, f"Could not query {name.lower()} permissions")

    apps = [line for line in output.splitlines() if line.strip()]

    if not apps:
        return CheckResult.pass_(Category.privacy, name, f"No apps with {name.lower()} permission").with_weight(0)

    return (
        CheckResult.pass_(Category.privacy, name, f"{len(apps)} app(s): {truncate_list(apps, 5)}")
        .with_weight(0)
        .with_detail("Review these permissions in System Settings > Privacy & Security")
    )
