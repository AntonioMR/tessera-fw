#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks the no-dynamic-allocation rule P3 (docs/coding_standard.md).

Product code (app/, lib/, drivers/, boards/, include/) does not allocate memory at run time: no
C library allocator (Rule 21.3) and no Zephyr kernel or system heap allocator. Memory is defined
statically. Calls are searched in the code with comments and string literals removed.

Usage:
  check_dynamic_allocation.py [FILE ...]   check these files (pre-commit passes the staged ones)
  check_dynamic_allocation.py              check every tracked C file of the product code
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

C_SUFFIXES = (".c", ".h")
PRODUCT_DIRECTORIES = ("app", "lib", "drivers", "boards", "include")

FORBIDDEN_FUNCTIONS = (
    # C library (Rule 21.3)
    "malloc",
    "calloc",
    "realloc",
    "free",
    "aligned_alloc",
    # Zephyr kernel heap
    "k_malloc",
    "k_calloc",
    "k_realloc",
    "k_free",
    "k_aligned_alloc",
)
# Zephyr heaps: every function of the k_heap and sys_heap APIs.
FORBIDDEN_PREFIXES = ("k_heap_", "sys_heap_")

CALL = re.compile(
    r"\b("
    + "|".join(FORBIDDEN_FUNCTIONS)
    + "|"
    + "|".join(f"{prefix}\\w+" for prefix in FORBIDDEN_PREFIXES)
    + r")\s*\("
)
# Comments and string or character literals, replaced by blanks of the same shape so that line
# numbers are kept.
COMMENT_OR_LITERAL = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL
)


def blank_out(match: re.Match) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def is_product_code(relative_path: Path) -> bool:
    return bool(relative_path.parts) and relative_path.parts[0] in PRODUCT_DIRECTORIES


def check_file(path: Path) -> list[str]:
    content = path.read_text(encoding="utf-8", errors="replace")
    code = COMMENT_OR_LITERAL.sub(blank_out, content)
    errors = []
    for match in CALL.finditer(code):
        line_number = code.count("\n", 0, match.start()) + 1
        location = path.relative_to(REPOSITORY_ROOT)
        errors.append(
            f"{location}:{line_number}: dynamic allocation '{match.group(1)}()' "
            "is not allowed (rule P3)"
        )
    return errors


def tracked_c_files() -> list[Path]:
    output = subprocess.run(
        ["git", "ls-files", "--", *(f"*{suffix}" for suffix in C_SUFFIXES)],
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

    files = [path.resolve() for path in options.files] or tracked_c_files()
    errors = []
    for path in files:
        if path.suffix in C_SUFFIXES and is_product_code(path.relative_to(REPOSITORY_ROOT)):
            errors += check_file(path)

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
