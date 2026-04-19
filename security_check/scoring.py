from __future__ import annotations

from .check_model import CheckResult, Status


class Score:
    def __init__(self, earned: int, possible: int):
        self.earned = earned
        self.possible = possible

    @classmethod
    def from_results(cls, results: list[CheckResult]) -> "Score":
        earned = 0
        possible = 0
        for result in results:
            if result.weight == 0 or result.status == Status.skip:
                continue
            possible += result.weight
            if result.status == Status.pass_status:
                earned += result.weight
            elif result.status == Status.warn:
                earned += result.weight // 2
        return cls(earned, possible)

    def percentage(self) -> int:
        if self.possible > 0:
            return round(self.earned / self.possible * 100)
        return 0

    def grade(self) -> str:
        pct = self.percentage()
        if pct >= 95:
            return "A+"
        if pct >= 90:
            return "A"
        if pct >= 85:
            return "B+"
        if pct >= 80:
            return "B"
        if pct >= 70:
            return "C"
        if pct >= 60:
            return "D"
        return "F"
