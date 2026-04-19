# security-check

A macOS security audit CLI tool that checks your system configuration for common security issues and provides a scored report.

This is a Python port of the original shell-based [security-check](https://github.com/idlework/security-check) by [idlework](https://github.com/idlework). All credit for the original concept, checks, and structure goes to them.

## Features

- Checks across 9 security categories: System Protection, Encryption, Firewall, Malware, Updates, Network, Hardware, User Security, and Privacy
- Scored report with letter grade
- Verbose mode with fix hints for failed checks
- JSON output for scripting and automation
- Diff mode to track changes between runs
- Filter by category

## Installation

Requires Python 3.12+.

```bash
pip install uv
uv tool install git+https://github.com/namuan/security-check
```

Or clone and run locally:

```bash
git clone https://github.com/namuan/security-check
cd security-check
uv run security-check
```

## Usage

```
security-check [OPTIONS]

Options:
  --json            Output results as JSON
  -v, --verbose     Show detailed information for each check
  --category TEXT   Run only checks in a specific category
  --list            List all available checks without running them
  --diff            Show changes since last run
  --help            Show this message and exit
```

### Examples

```bash
# Run all checks
security-check

# Verbose output with fix hints
security-check -v

# Filter to a single category
security-check --category firewall

# JSON output
security-check --json

# Show what changed since last run
security-check --diff

# List available categories and check counts
security-check --list
```

## Security Categories

| Category | What it checks |
|---|---|
| System Protection | SIP, Gatekeeper, Secure Boot, custom CA certificates |
| Encryption | FileVault disk encryption |
| Firewall | macOS application firewall, stealth mode |
| Malware | XProtect, MRT, Malware Removal Tool status |
| Updates | OS updates, automatic update settings |
| Network | DNS-over-HTTPS, VPN, open ports |
| Hardware | T2/Apple Silicon secure enclave, EFI integrity |
| User Security | Password policies, screen lock, remote login/SSH |
| Privacy | Location services, analytics sharing, Spotlight suggestions |

## Credits

Original project: **[security-check](https://github.com/idlework/security-check)** by [idlework](https://github.com/idlework)

This repository is a Python rewrite of that shell script, preserving the same check structure and philosophy while adding features like JSON output, diff tracking, scoring, and a rich terminal UI.

## License

See the original project for licensing information.
