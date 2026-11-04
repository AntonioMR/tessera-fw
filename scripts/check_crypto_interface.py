#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Checks the cryptographic interface rule P10 (docs/coding_standard.md).

The modules above the crypto service reach cryptography through its interface only
(<tessera/crypto_interface.h>). In app/ and lib/, outside the crypto service (lib/services/crypto/):
- no call of a PSA Crypto function, except the accessors of psa_key_attributes_t; PSA types,
  constants and macros are allowed;
- no call of Mbed TLS, of the STSAFE-A120 driver or of STSELib;
- no include of a Mbed TLS header, of the STSAFE-A120 driver headers or of STSELib.
Calls are searched in the code with comments and string literals removed.

Usage:
  check_crypto_interface.py [FILE ...]   check these files (pre-commit passes the staged ones)
  check_crypto_interface.py              check every tracked C file of the checked directories
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

C_SUFFIXES = (".c", ".h")
CHECKED_DIRECTORIES = ("app", "lib")
CRYPTO_SERVICE_DIRECTORY = ("lib", "services", "crypto")

# Accessors of psa_key_attributes_t: they read or write the structure only, and the interface keeps
# the PSA type.
ATTRIBUTE_ACCESSORS = frozenset(
    (
        "psa_key_attributes_init",
        "psa_reset_key_attributes",
        "psa_set_key_id",
        "psa_set_key_lifetime",
        "psa_set_key_type",
        "psa_set_key_bits",
        "psa_set_key_usage_flags",
        "psa_set_key_algorithm",
        "psa_get_key_id",
        "psa_get_key_lifetime",
        "psa_get_key_type",
        "psa_get_key_bits",
        "psa_get_key_usage_flags",
        "psa_get_key_algorithm",
    )
)

CALL = re.compile(r"\b((?:psa|mbedtls|stsafe_a120|stsafea|stse)_\w+)\s*\(")
INCLUDE_DIRECTIVE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^>"]+)[>"]', re.MULTILINE)
FORBIDDEN_HEADER = re.compile(
    r"^(?:mbedtls/|tessera/drivers/stsafe_a120|(?:.*/)?stse_|(?:.*/)?stsafea_)"
)
# Comments and string or character literals, replaced by blanks of the same shape so that line
# numbers are kept. Include directives are searched before, in the original text.
COMMENT_OR_LITERAL = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'', re.DOTALL
)


def blank_out(match: re.Match) -> str:
    return re.sub(r"[^\n]", " ", match.group(0))


def is_checked(relative_path: Path) -> bool:
    parts = relative_path.parts
    if not parts or parts[0] not in CHECKED_DIRECTORIES:
        return False
    return parts[: len(CRYPTO_SERVICE_DIRECTORY)] != CRYPTO_SERVICE_DIRECTORY


def check_file(path: Path) -> list[str]:
    content = path.read_text(encoding="utf-8", errors="replace")
    location = path.relative_to(REPOSITORY_ROOT)
    errors = []

    for match in INCLUDE_DIRECTIVE.finditer(content):
        if FORBIDDEN_HEADER.match(match.group(1)):
            line_number = content.count("\n", 0, match.start()) + 1
            errors.append(
                f"{location}:{line_number}: include of <{match.group(1)}>: use "
                "<tessera/crypto_interface.h> (rule P10)"
            )

    code = COMMENT_OR_LITERAL.sub(blank_out, content)
    for match in CALL.finditer(code):
        name = match.group(1)
        if name in ATTRIBUTE_ACCESSORS:
            continue
        line_number = code.count("\n", 0, match.start()) + 1
        errors.append(
            f"{location}:{line_number}: call of '{name}()': use the cryptographic interface "
            "of the crypto service (rule P10)"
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
        if path.suffix in C_SUFFIXES and is_checked(path.relative_to(REPOSITORY_ROOT)):
            errors += check_file(path)

    for error in errors:
        print(error, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
