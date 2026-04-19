from __future__ import annotations

import os
import subprocess
import sys
from datetime import datetime, timezone
from typing import Optional


class Context:
    def __init__(self, is_root: bool):
        self.is_root = is_root

    @classmethod
    def detect(cls) -> "Context":
        is_root = os.getuid() == 0
        return cls(is_root)


def run_command(cmd: str, args: list[str], timeout: Optional[float] = None) -> str:
    try:
        result = subprocess.run(
            [cmd] + args,
            capture_output=True,
            text=True,
            timeout=timeout or 10,
        )
        output = result.stdout if result.stdout.strip() else result.stderr
        if output:
            return output
        if result.returncode != 0:
            raise RuntimeError(f"{cmd} exited with code {result.returncode}")
        return output
    except FileNotFoundError as e:
        raise RuntimeError(f"Failed to run {cmd}: {e}")
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"{cmd} timed out after {timeout}s")


def run_defaults_read(domain: str, key: str) -> str:
    return run_command("defaults", ["read", domain, key])


def extract_field(output: str, field: str) -> Optional[str]:
    for line in output.splitlines():
        if field in line:
            parts = line.split(":", 1)
            if len(parts) == 2:
                return parts[1].strip()
    return None
