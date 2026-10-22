#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks the hardware isolation rule H1 (docs/coding_standard.md, P5).

nrfx, nRF HAL and SoC headers, and headers exclusive to the nRF Connect SDK may be included only
under drivers/ and boards/ (and their tests). Every other C file must reach the hardware through
upstream Zephyr APIs, so that it builds for native_sim and does not depend on the SoC.

A header is rejected when:
- its file name starts with nrf (nrfx, MDK and nRF-specific Zephyr headers), its path starts
  with hal/nrf_ or soc/, or it is soc.h, or
- it exists in an include directory of the nRF Connect SDK (nrf/include), nrfxlib or the Nordic
  HAL, which are found in the west workspace.

Usage:
  check_hardware_isolation.py [FILE ...]   check these files (pre-commit passes the staged ones)
  check_hardware_isolation.py              check every tracked C file of the repository
"""

import argparse
import configparser
import os
import re
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

C_SUFFIXES = (".c", ".h")
# Directories allowed to use the SoC and the nRF Connect SDK, at the top level and under tests/.
HARDWARE_DIRECTORIES = ("drivers", "boards")

INCLUDE_DIRECTIVE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')
SOC_HEADER_PREFIXES = ("hal/nrf_", "soc/")
# Matched on the file name, so that nRF headers of Zephyr (zephyr/.../nrf_*.h) are rejected too.
SOC_HEADER_NAME_PREFIX = "nrf"
SOC_HEADERS = ("soc.h",)


def find_workspace_projects_directory() -> Path | None:
    """Directory that holds the west projects (zephyr, nrf, nrfxlib), or None if not found."""
    zephyr_base = os.environ.get("ZEPHYR_BASE")
    if zephyr_base:
        return Path(zephyr_base).resolve().parent
    for directory in (REPOSITORY_ROOT, *REPOSITORY_ROOT.parents):
        west_config = directory / ".west" / "config"
        if west_config.is_file():
            parser = configparser.ConfigParser()
            parser.read(west_config, encoding="utf-8")
            base = parser.get("zephyr", "base", fallback=None)
            if base:
                return (directory / base).resolve().parent
    return None


def sdk_include_directories(projects_directory: Path) -> list[Path]:
    """Include directories of the nRF Connect SDK, nrfxlib and the Nordic HAL (nrfx, MDK)."""
    nordic_hal = projects_directory / "modules" / "hal" / "nordic"
    directories = [projects_directory / "nrf" / "include", nordic_hal / "nrfx"]
    directories += sorted((projects_directory / "nrfxlib").glob("**/include"))
    directories += sorted(nordic_hal.glob("**/include"))
    directories += sorted(nordic_hal.glob("**/mdk"))
    return [directory for directory in directories if directory.is_dir()]


def is_in_hardware_directory(relative_path: Path) -> bool:
    parts = relative_path.parts
    if parts and parts[0] == "tests":
        parts = parts[1:]
    return bool(parts) and parts[0] in HARDWARE_DIRECTORIES


def rejection_reason(
    header: str, quoted: bool, including_file: Path, include_directories: list[Path]
) -> str | None:
    if quoted and (including_file.parent / header).is_file():
        return None
    if (
        header in SOC_HEADERS
        or header.startswith(SOC_HEADER_PREFIXES)
        or Path(header).name.startswith(SOC_HEADER_NAME_PREFIX)
    ):
        return "SoC or nRF HAL header"
    for directory in include_directories:
        if (directory / header).is_file():
            return "nRF Connect SDK or Nordic HAL header"
    return None


def check_file(path: Path, include_directories: list[Path]) -> list[str]:
    errors = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for line_number, line in enumerate(lines, start=1):
        match = INCLUDE_DIRECTIVE.match(line)
        if not match:
            continue
        delimiter, header = match.groups()
        reason = rejection_reason(header, delimiter == '"', path, include_directories)
        if reason:
            location = path.relative_to(REPOSITORY_ROOT)
            errors.append(
                f"{location}:{line_number}: {reason} '{header}' outside "
                f"{' and '.join(HARDWARE_DIRECTORIES)}/ (rule H1)"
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
    parser.add_argument(
        "--projects-directory",
        type=Path,
        help="directory of the west projects (default: from ZEPHYR_BASE or the west workspace)",
    )
    options = parser.parse_args(arguments)

    projects_directory = options.projects_directory or find_workspace_projects_directory()
    if projects_directory is None:
        print(
            "check_hardware_isolation.py: west workspace not found "
            "(set ZEPHYR_BASE or run inside the workspace)",
            file=sys.stderr,
        )
        return 2
    include_directories = sdk_include_directories(projects_directory)
    if not include_directories:
        print(
            f"check_hardware_isolation.py: no nRF Connect SDK in {projects_directory}",
            file=sys.stderr,
        )
        return 2

    files = [path.resolve() for path in options.files] or tracked_c_files()
    errors = []
    for path in files:
        relative_path = path.relative_to(REPOSITORY_ROOT)
        if path.suffix in C_SUFFIXES and not is_in_hardware_directory(relative_path):
            errors += check_file(path, include_directories)

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
