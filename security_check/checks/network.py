from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from ..check_model import Category, CheckResult, truncate_list
from ..runner import Context, run_command


def run_checks(ctx: Context) -> list[CheckResult]:
    services = run_command("launchctl", ["list"]).rstrip()
    home = os.environ.get("HOME", "/tmp")

    return [
        check_ssh(ctx),
        check_sharing_service(services, "com.apple.smbd", "File Sharing"),
        check_sharing_service(services, "com.apple.screensharing", "Screen Sharing"),
        check_remote_management(),
        check_dns(),
        check_listening_ports(),
        check_ssh_keys(home),
        check_authorized_keys(home),
        check_vpn(),
    ]


def check_ssh(ctx: Context) -> CheckResult:
    try:
        output = run_command("systemsetup", ["-getremotelogin"])
        if "Off" in output:
            return CheckResult.pass_(Category.network, "Remote Login (SSH)", "SSH is disabled").with_weight(5)
        if "On" in output:
            return CheckResult.warn(Category.network, "Remote Login (SSH)", "SSH is enabled").with_weight(5).with_fix_hint("Disable in System Settings > General > Sharing > Remote Login")
    except RuntimeError:
        pass

    if not ctx.is_root:
        return CheckResult.skip(Category.network, "Remote Login (SSH)", "Requires sudo to check")

    try:
        output = run_command("lsof", ["-Pni", "TCP:22"])
        if "LISTEN" in output:
            return CheckResult.warn(Category.network, "Remote Login (SSH)", "SSH is listening on port 22").with_weight(5).with_fix_hint("Disable in System Settings > General > Sharing > Remote Login")
        return CheckResult.pass_(Category.network, "Remote Login (SSH)", "SSH is not listening").with_weight(5)
    except RuntimeError:
        return CheckResult.pass_(Category.network, "Remote Login (SSH)", "SSH is not listening").with_weight(5)


def check_sharing_service(services: str, service_id: str, name: str) -> CheckResult:
    if any(service_id in line for line in services.splitlines()):
        return CheckResult.warn(Category.network, name, f"{name} is active").with_weight(5).with_fix_hint(f"Disable in System Settings > General > Sharing > {name}")
    return CheckResult.pass_(Category.network, name, f"{name} is disabled").with_weight(5)


def check_remote_management() -> CheckResult:
    try:
        output = run_command("defaults", ["read", "/Library/Preferences/com.apple.RemoteManagement", "ARD_AllLocalUsers"])
        if output.strip() == "1":
            return CheckResult.warn(Category.network, "Remote Management", "Apple Remote Desktop is enabled").with_weight(5).with_fix_hint("Disable in System Settings > General > Sharing > Remote Management")
        return CheckResult.pass_(Category.network, "Remote Management", "Remote management is not configured").with_weight(5)
    except RuntimeError:
        return CheckResult.pass_(Category.network, "Remote Management", "Remote management is not configured").with_weight(5)


def check_dns() -> CheckResult:
    service = find_active_network_service() or "Wi-Fi"
    try:
        output = run_command("networksetup", ["-getdnsservers", service])
        if "There aren't any DNS Servers" in output:
            return (
                CheckResult.warn(Category.network, "DNS Configuration", "Using default ISP DNS (no custom DNS set)")
                .with_weight(3)
                .with_fix_hint("Consider using a privacy-focused DNS like 1.1.1.1 or 9.9.9.9")
            )
        servers = [line.strip() for line in output.strip().splitlines()[:3]]
        return CheckResult.pass_(Category.network, "DNS Configuration", f"Custom DNS: {', '.join(servers)}").with_weight(3)
    except RuntimeError:
        return CheckResult.skip(Category.network, "DNS Configuration", "Could not check DNS settings")


def check_listening_ports() -> CheckResult:
    try:
        output = run_command("lsof", ["-iTCP", "-sTCP:LISTEN", "-nP"])
    except RuntimeError:
        return CheckResult.skip(Category.network, "Listening Ports", "Could not check listening ports")

    known_safe = {"rapportd", "ControlCe", "UserEvent", "SystemUIServer", "sharingd", "remoted", "WiFiAgent"}
    listeners = []

    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 9:
            continue
        process = fields[0]
        addr = fields[8]
        port = addr.rsplit(":", 1)[-1]
        entry = f"{process}:{port}"
        if entry not in listeners:
            listeners.append(entry)

    if not listeners:
        return CheckResult.pass_(Category.network, "Listening Ports", "No TCP listeners found").with_weight(3)

    unexpected = [l for l in listeners if not any(l.startswith(s) for s in known_safe)]

    if not unexpected:
        return CheckResult.pass_(Category.network, "Listening Ports", f"{len(listeners)} listener(s), all known services").with_weight(3)

    return (
        CheckResult.warn(Category.network, "Listening Ports", f"{len(unexpected)} unexpected: {truncate_list(unexpected, 5)}")
        .with_weight(3)
        .with_detail(", ".join(listeners))
    )


def check_ssh_keys(home: str) -> CheckResult:
    ssh_dir = Path(home) / ".ssh"
    if not ssh_dir.exists():
        return CheckResult.pass_(Category.network, "SSH Keys", "No SSH directory found").with_weight(3)

    pub_keys = []
    try:
        for entry in ssh_dir.iterdir():
            if entry.suffix == ".pub" and entry.is_file():
                content = entry.read_text()
                key_type = content.split()[0] if content.split() else "unknown"
                pub_keys.append(f"{entry.name} ({key_type.replace('ssh-', '')})")
    except OSError:
        return CheckResult.skip(Category.network, "SSH Keys", "Could not read ~/.ssh directory")

    if not pub_keys:
        return CheckResult.pass_(Category.network, "SSH Keys", "No SSH public keys found").with_weight(3)

    has_dsa = any("(dss)" in k or "(dsa)" in k for k in pub_keys)
    if has_dsa:
        return (
            CheckResult.warn(Category.network, "SSH Keys", f"{len(pub_keys)} key(s) found, includes weak DSA key")
            .with_weight(3)
            .with_fix_hint("Replace DSA keys with Ed25519: ssh-keygen -t ed25519")
            .with_detail(", ".join(pub_keys))
        )

    return CheckResult.pass_(Category.network, "SSH Keys", f"{len(pub_keys)} key(s): {', '.join(pub_keys)}").with_weight(3)


def check_authorized_keys(home: str) -> CheckResult:
    auth_keys = Path(home) / ".ssh" / "authorized_keys"
    if not auth_keys.exists():
        return CheckResult.pass_(Category.network, "Authorized Keys", "No authorized_keys file").with_weight(3)

    try:
        content = auth_keys.read_text()
        count = sum(1 for line in content.splitlines() if line.strip() and not line.strip().startswith("#"))
        if count == 0:
            return CheckResult.pass_(Category.network, "Authorized Keys", "authorized_keys is empty").with_weight(3)
        return (
            CheckResult.warn(Category.network, "Authorized Keys", f"{count} authorized key(s) allow remote access")
            .with_weight(3)
            .with_fix_hint("Review ~/.ssh/authorized_keys for unexpected entries")
        )
    except OSError:
        return CheckResult.skip(Category.network, "Authorized Keys", "Could not read authorized_keys")


def check_vpn() -> CheckResult:
    try:
        output = run_command("scutil", ["--nc", "list"])
    except RuntimeError:
        return CheckResult.skip(Category.network, "VPN Configuration", "Could not check VPN configuration")

    vpns = [line for line in output.splitlines() if "(Disconnected)" in line or "(Connected)" in line]

    if not vpns:
        return (
            CheckResult.warn(Category.network, "VPN Configuration", "No VPN configured")
            .with_weight(3)
            .with_fix_hint("Consider setting up a VPN for network privacy")
        )

    connected = sum(1 for line in vpns if "(Connected)" in line)
    if connected > 0:
        msg = f"{len(vpns)} VPN(s) configured, {connected} connected"
    else:
        msg = f"{len(vpns)} VPN(s) configured, none active"
    return CheckResult.pass_(Category.network, "VPN Configuration", msg).with_weight(3)


def find_active_network_service() -> Optional[str]:
    try:
        route_output = run_command("route", ["-n", "get", "default"])
    except RuntimeError:
        return None

    interface = None
    for line in route_output.splitlines():
        if "interface:" in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                interface = parts[1].strip()
                break

    if not interface:
        return None

    try:
        services_output = run_command("networksetup", ["-listallhardwareports"])
    except RuntimeError:
        return None

    current_service = None
    for line in services_output.splitlines():
        if line.startswith("Hardware Port: "):
            current_service = line[len("Hardware Port: "):]
        elif line.startswith("Device:") and interface in line:
            return current_service

    return "Wi-Fi"
