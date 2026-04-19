from __future__ import annotations

from enum import Enum
from typing import Optional


class Status(str, Enum):
    pass_status = "pass"
    warn = "warn"
    fail = "fail"
    skip = "skip"


class Category(str, Enum):
    system_protection = "system_protection"
    encryption = "encryption"
    firewall = "firewall"
    malware_protection = "malware_protection"
    software_updates = "software_updates"
    network = "network"
    hardware = "hardware"
    user_security = "user_security"
    privacy = "privacy"

    def label(self) -> str:
        return {
            Category.system_protection: "System Protection",
            Category.encryption: "Encryption",
            Category.firewall: "Firewall",
            Category.malware_protection: "Malware Protection",
            Category.software_updates: "Software Updates",
            Category.network: "Network",
            Category.hardware: "Hardware",
            Category.user_security: "User Security",
            Category.privacy: "Privacy",
        }[self]

    @classmethod
    def all(cls):
        return [
            Category.system_protection,
            Category.encryption,
            Category.firewall,
            Category.malware_protection,
            Category.software_updates,
            Category.network,
            Category.hardware,
            Category.user_security,
            Category.privacy,
        ]

    def matches_filter(self, filter_str: str) -> bool:
        return filter_str in self.label().lower().replace(" ", "_")


def count_by_status(results: list["CheckResult"]) -> tuple[int, int, int, int]:
    passed = warned = failed = skipped = 0
    for r in results:
        if r.status == Status.pass_status:
            passed += 1
        elif r.status == Status.warn:
            warned += 1
        elif r.status == Status.fail:
            failed += 1
        else:
            skipped += 1
    return passed, warned, failed, skipped


class CheckResult:
    __slots__ = ("category", "name", "status", "message", "detail", "fix_hint", "weight")

    def __init__(
        self,
        category: Category,
        status: Status,
        name: str,
        message: str,
        detail: Optional[str] = None,
        fix_hint: Optional[str] = None,
        weight: int = 5,
    ):
        self.category = category
        self.name = name
        self.status = status
        self.message = message
        self.detail = detail
        self.fix_hint = fix_hint
        self.weight = 0 if status == Status.skip else weight

    @classmethod
    def pass_(cls, category: Category, name: str, message: str) -> "CheckResult":
        return cls(category, Status.pass_status, name, message)

    @classmethod
    def warn(cls, category: Category, name: str, message: str) -> "CheckResult":
        return cls(category, Status.warn, name, message)

    @classmethod
    def fail(cls, category: Category, name: str, message: str) -> "CheckResult":
        return cls(category, Status.fail, name, message)

    @classmethod
    def skip(cls, category: Category, name: str, message: str) -> "CheckResult":
        return cls(category, Status.skip, name, message)

    def with_weight(self, weight: int) -> "CheckResult":
        self.weight = weight
        return self

    def with_detail(self, detail: str) -> "CheckResult":
        self.detail = detail
        return self

    def with_fix_hint(self, hint: str) -> "CheckResult":
        self.fix_hint = hint
        return self


def truncate_list(items: list[str], max_items: int) -> str:
    display = items[:max_items]
    suffix = f" (+{len(items) - max_items} more)" if len(items) > max_items else ""
    return f"{', '.join(display)}{suffix}"
