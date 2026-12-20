#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Version and identity of a firmware build (docs/versioning.md).

The version, version.subversion.revision, is the content of app/VERSION, in the format of the
VERSION file of Zephyr, as it stands in the working tree: the version that the build signs. The
identity of the build comes from git: the commit, its date, the branch, and whether the working
tree holds changes that are not committed. A shallow clone has them all. A build outside a git
checkout, such as from a source archive, has no commit.

Show the version and the identity that a build of the working tree gets:

    python3 scripts/firmware_version.py show
"""

from __future__ import annotations

import argparse
import datetime
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
VERSION_FILE = REPOSITORY_ROOT / "app" / "VERSION"

# Keys of the VERSION file of Zephyr: version, subversion, revision and build number. The build of
# Zephyr reads the first "<key> = <digits>" of the file (cmake/modules/version.cmake): the same
# expression reads the same value.
VERSION_KEY = "VERSION_MAJOR"
SUBVERSION_KEY = "VERSION_MINOR"
REVISION_KEY = "PATCHLEVEL"
TWEAK_KEY = "VERSION_TWEAK"
# The USB device release holds the version and the subversion in two decimal digits each.
VERSION_MAXIMUM = 99
SUBVERSION_MAXIMUM = 99
# Limits of the build of Zephyr for the revision and the build number.
REVISION_MAXIMUM = 255
TWEAK_MAXIMUM = 255
# Fields of the security counter, as imgtool derives it from the version (--security-counter auto).
VERSION_SHIFT = 24
SUBVERSION_SHIFT = 16
# Binary-coded decimal: four bits per decimal digit.
DECIMAL_BASE = 10
DIGIT_BITS = 4
DEVICE_RELEASE_VERSION_SHIFT = 8

# Hexadecimal digits of the commit kept by the build: its first 32 bits.
COMMIT_PREFIX_LENGTH = 8
COMMIT_PREFIX_BASE = 16
# Size of the branch in the version information of an image, terminator included.
BRANCH_SIZE = 32
# Environment variable that gives the branch, also an empty one: the CI, whose checkout has no
# branch, and the production build, whose images carry none.
BRANCH_ENVIRONMENT = "TESSERA_BRANCH"
# Characters of a branch name that the build keeps: the others become "-".
UNSAFE_BRANCH_CHARACTER = re.compile(r"[^A-Za-z0-9._-]")
BRANCH_REPLACEMENT = "-"


class VersionError(Exception):
    """The version file is missing, incomplete or out of the limits."""


@dataclass(frozen=True)
class Version:
    """The version of the firmware: version.subversion.revision, and the build number."""

    version: int
    subversion: int
    revision: int
    tweak: int

    def text(self) -> str:
        """The version as "version.subversion.revision"."""
        return f"{self.version}.{self.subversion}.{self.revision}"

    def security_counter(self) -> int:
        """The security counter of an application image of this version, as the build signs it."""
        return (
            (self.version << VERSION_SHIFT) | (self.subversion << SUBVERSION_SHIFT) | self.revision
        )

    def device_release(self) -> int:
        """The USB device release (bcdDevice): version and subversion in binary-coded decimal."""
        return (
            binary_coded_decimal(self.version) << DEVICE_RELEASE_VERSION_SHIFT
        ) | binary_coded_decimal(self.subversion)


@dataclass(frozen=True)
class Identity:
    """The identity of a build: its commit, the date of the commit, the branch and whether the
    working tree holds changes that are not committed."""

    # Full hash of the commit, None outside a git checkout
    commit: str | None
    # Committer date of the commit, in seconds since 1970 (UTC), 0 without a commit
    commit_date: int
    # Branch, with its unsafe characters replaced; empty when there is none
    branch: str
    dirty: bool

    def commit_prefix(self) -> str:
        """The first hexadecimal digits of the commit, empty without a commit."""
        return self.commit[:COMMIT_PREFIX_LENGTH] if self.commit else ""

    def commit_word(self) -> int:
        """The first 32 bits of the commit, 0 without a commit."""
        return int(self.commit_prefix(), COMMIT_PREFIX_BASE) if self.commit else 0

    def commit_day(self) -> datetime.date | None:
        """The day of the commit (UTC), None without a commit."""
        if self.commit is None:
            return None
        return datetime.datetime.fromtimestamp(self.commit_date, datetime.UTC).date()


def binary_coded_decimal(value: int) -> int:
    """A value from 0 to 99 in binary-coded decimal: one decimal digit in each four bits."""
    return ((value // DECIMAL_BASE) << DIGIT_BITS) | (value % DECIMAL_BASE)


def read_field(text: str, key: str, maximum: int, path: Path) -> int:
    """One field of a version file, checked against its maximum."""
    match = re.search(rf"{key} = ([0-9]*)", text)
    if match is None or not match.group(1):
        raise VersionError(f"{path}: no {key}")
    value = int(match.group(1))
    if value > maximum:
        raise VersionError(f"{path}: {key} is {value}, at most {maximum} (docs/versioning.md)")
    return value


def read_version(path: Path = VERSION_FILE) -> Version:
    """The version of a version file in the format of the VERSION file of Zephyr."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise VersionError(f"{path}: {error.strerror}") from error
    return Version(
        version=read_field(text, VERSION_KEY, VERSION_MAXIMUM, path),
        subversion=read_field(text, SUBVERSION_KEY, SUBVERSION_MAXIMUM, path),
        revision=read_field(text, REVISION_KEY, REVISION_MAXIMUM, path),
        tweak=read_field(text, TWEAK_KEY, TWEAK_MAXIMUM, path),
    )


def git(repository: Path, *arguments: str) -> subprocess.CompletedProcess:
    """Run git in the repository; the caller checks the result. The optional locks are off, so
    that builds that run at the same time never write the index."""
    return subprocess.run(
        ["git", "--no-optional-locks", "-C", str(repository), *arguments],
        capture_output=True,
        text=True,
        check=False,
    )


def is_checkout_root(repository: Path) -> bool:
    """Whether the directory is the root of a git working tree. A source archive unpacked inside
    another working tree is not: the commit of that tree is not the commit of the firmware."""
    result = git(repository, "rev-parse", "--show-toplevel")
    if result.returncode != 0:
        return False
    return Path(result.stdout.strip()).resolve() == repository.resolve()


def sanitized_branch(name: str) -> str:
    """A branch name with its unsafe characters replaced, cut to fit the version information."""
    return UNSAFE_BRANCH_CHARACTER.sub(BRANCH_REPLACEMENT, name)[: BRANCH_SIZE - 1]


def read_branch(repository: Path, environment: Mapping[str, str]) -> str:
    """The branch: the environment variable when it is set, else the branch checked out, else
    none (a detached head)."""
    if BRANCH_ENVIRONMENT in environment:
        return sanitized_branch(environment[BRANCH_ENVIRONMENT])
    result = git(repository, "symbolic-ref", "--short", "-q", "HEAD")
    if result.returncode != 0:
        return ""
    return sanitized_branch(result.stdout.strip())


def read_identity(
    repository: Path = REPOSITORY_ROOT, environment: Mapping[str, str] | None = None
) -> Identity:
    """The identity of a build of the working tree of the repository."""
    if environment is None:
        environment = os.environ
    if not is_checkout_root(repository):
        return Identity(commit=None, commit_date=0, branch="", dirty=False)
    head = git(repository, "log", "-1", "--format=%H %ct")
    if head.returncode != 0:
        raise VersionError(f"{repository}: git log failed: {head.stderr.strip()}")
    commit, commit_date = head.stdout.split()
    status = git(repository, "status", "--porcelain", "--untracked-files=no")
    if status.returncode != 0:
        raise VersionError(f"{repository}: git status failed: {status.stderr.strip()}")
    return Identity(
        commit=commit,
        commit_date=int(commit_date),
        branch=read_branch(repository, environment),
        dirty=bool(status.stdout.strip()),
    )


def describe(version: Version, identity: Identity) -> str:
    """The version and the identity of a build, for a reader."""
    lines = [
        f"version {version.text()} (security counter 0x{version.security_counter():08x}, "
        f"USB device release 0x{version.device_release():04x})"
    ]
    if identity.commit is None:
        lines.append("no commit: not a git checkout")
    else:
        branch = identity.branch or "none"
        changes = "changes not committed" if identity.dirty else "no changes"
        lines.append(
            f"commit {identity.commit_prefix()} of {identity.commit_day()}, branch {branch}, "
            f"{changes}"
        )
    return "\n".join(lines)


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    """The command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="show the version and the identity of a build")
    show.add_argument("--version-file", type=Path, default=VERSION_FILE, help="version file")
    show.add_argument(
        "--repository", type=Path, default=REPOSITORY_ROOT, help="root of the working tree"
    )
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    """Run the command; 1 when the version or the identity cannot be read."""
    options = parse_arguments(arguments)
    try:
        version = read_version(options.version_file)
        identity = read_identity(options.repository)
    except VersionError as error:
        print(f"firmware_version: {error}", file=sys.stderr)
        return 1
    print(describe(version, identity))
    return 0


if __name__ == "__main__":
    sys.exit(main())
