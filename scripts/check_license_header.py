#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks the license header rule P9 (docs/coding_standard.md).

Every file of the repository states its license with an SPDX-License-Identifier line in its
first lines. Files of this project carry "Copyright (c) <year> Antonio Morales" and
Apache-2.0; copies of third-party files keep their own license.

Not checked: documentation (*.md), the LICENSE file, empty placeholders (.gitkeep), key files
(*.pem, which some parsers reject with text before the key) and test fixtures (directories that
hold a .traceability-ignore marker).

Usage:
  check_license_header.py [FILE ...]   check these files (pre-commit passes the staged ones)
  check_license_header.py              check every tracked file of the repository
"""

import argparse
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

# The SPDX line must be within the first lines, after a shebang and the copyright notice.
HEADER_LINE_COUNT = 10
SPDX_TAG = "SPDX-License-Identifier:"

EXCLUDED_NAMES = ("LICENSE", ".gitkeep")
EXCLUDED_SUFFIXES = (".md", ".pem")
FIXTURE_MARKER = ".traceability-ignore"


def is_excluded(path: Path) -> bool:
    if path.name in EXCLUDED_NAMES or path.suffix in EXCLUDED_SUFFIXES:
        return True
    for directory in path.parents:
        if (directory / FIXTURE_MARKER).is_file():
            return True
        if directory == REPOSITORY_ROOT:
            break
    return False


def has_license_header(path: Path) -> bool:
    with path.open(encoding="utf-8", errors="replace") as file:
        for _ in range(HEADER_LINE_COUNT):
            line = file.readline()
            if not line:
                break
            if SPDX_TAG in line:
                return True
    return False


def tracked_files() -> list[Path]:
    output = subprocess.run(
        ["git", "ls-files"],
        cwd=REPOSITORY_ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return [REPOSITORY_ROOT / name for name in output.splitlines()]


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("files", nargs="*", type=Path, help="files to check (default: all)")
    options = parser.parse_args(arguments)

    files = [path.resolve() for path in options.files] or tracked_files()
    errors = []
    for path in files:
        if not path.is_file() or is_excluded(path):
            continue
        if not has_license_header(path):
            errors.append(
                f"{path.relative_to(REPOSITORY_ROOT)}: no {SPDX_TAG} line in the first "
                f"{HEADER_LINE_COUNT} lines (rule P9)"
            )

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
