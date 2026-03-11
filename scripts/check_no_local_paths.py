#!/usr/bin/env python3
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "macOS absolute user path",
        re.compile(r"/Users/[A-Za-z0-9._-]+(?:/[^\s\"']*)?"),
    ),
    (
        "Linux absolute user path",
        re.compile(r"/home/[A-Za-z0-9._-]+(?:/[^\s\"']*)?"),
    ),
    (
        "Windows absolute user path",
        re.compile(r"[A-Za-z]:\\\\Users\\\\[A-Za-z0-9._-]+(?:\\\\[^\s\"']*)?"),
    ),
    (
        "known local machine/user handle",
        re.compile(r"\b(?:welly@Wellys-MacBook-Pro|Wellys-MacBook|JustWelly-0)\b", re.IGNORECASE),
    ),
]

# Exclude this scanner itself to avoid self-matching on pattern literals.
SKIP_FILES = {
    "scripts/check_no_local_paths.py",
}


def list_tracked_files() -> list[str]:
    output = subprocess.check_output(["git", "ls-files", "-z"])
    return [item for item in output.decode("utf-8", errors="replace").split("\0") if item]


def is_binary(content: bytes) -> bool:
    return b"\0" in content[:4096]


def main() -> int:
    findings: list[tuple[str, int, str, str]] = []

    for rel_path in list_tracked_files():
        if rel_path in SKIP_FILES:
            continue

        path = Path(rel_path)
        if not path.is_file():
            continue

        raw = path.read_bytes()
        if is_binary(raw):
            continue

        text = raw.decode("utf-8", errors="replace")
        for line_no, line in enumerate(text.splitlines(), start=1):
            for label, pattern in PATTERNS:
                if pattern.search(line):
                    findings.append((rel_path, line_no, label, line.strip()))

    if findings:
        print("Potential local path/account leaks found:\n")
        for rel_path, line_no, label, line in findings:
            print(f"- {rel_path}:{line_no} [{label}]")
            print(f"  {line}")
        print("\nFailing check. Remove/replace these references before commit.")
        return 1

    print("No local path/account leaks detected.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

