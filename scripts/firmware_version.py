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

Generate the version information of an image (lib/platform/version/CMakeLists.txt runs it at every
build): the C source of struct version_info (<tessera/version.h>) and its record in JSON, each
written again only when it changes:

    python3 scripts/firmware_version.py generate --image application --hardware-revision 0 \
        --source version_image_info.c --record tessera_version.json

Copy the images of a sysbuild build under names that carry their version and identity, in
<build>/images/ (the sysbuild extension of the module runs it at the end of every build):

    python3 scripts/firmware_version.py name-images --build-directory build/tessera

The production build (scripts/build_production.py) gives the official names of a release, without
branch or build type, with --official and an output directory.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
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

# Images that carry version information, with their enum version_image value (<tessera/version.h>).
IMAGES = {
    "application": "VERSION_IMAGE_APPLICATION",
    "mcuboot_s0": "VERSION_IMAGE_MCUBOOT_S0",
    "mcuboot_s1": "VERSION_IMAGE_MCUBOOT_S1",
}
APPLICATION_IMAGE = "application"
# Classes of the signing keys, as the key check of the build records its verdict
# (scripts/check_signing_keys.py), with their enum version_signing_keys value.
SIGNING_KEYS = {
    "none": "VERSION_SIGNING_KEYS_NONE",
    "development": "VERSION_SIGNING_KEYS_DEVELOPMENT",
    "production": "VERSION_SIGNING_KEYS_PRODUCTION",
}
NO_SIGNING_KEYS = "none"
VERDICT_KEY = "verdict"
# Flags of the version information (<tessera/version.h>).
FLAG_DIRTY = "VERSION_INFO_FLAG_DIRTY"
FLAG_RELEASE = "VERSION_INFO_FLAG_RELEASE"
FLAG_NO_COMMIT = "VERSION_INFO_FLAG_NO_COMMIT"
# Limits of the counter and of the hardware revision of an image.
COUNTER_MAXIMUM = 0xFFFFFFFF
HARDWARE_REVISION_MAXIMUM = 7

# Names of the images (docs/versioning.md): prefixes, the branch of a build without one, the date of
# the commit, and the names of the build types and of a build with changes not committed.
APPLICATION_NAME_PREFIX = "tessera"
MCUBOOT_NAME_PREFIX = "tessera_mcuboot"
DETACHED_BRANCH_NAME = "detached"
NAME_DATE_FORMAT = "%y%m%d"
RELEASE_NAME = "release"
DEBUG_NAME = "debug"
DIRTY_NAME = "dirty"
NAME_SEPARATOR = "_"
# Record of the version information of an image, in its build directory.
RECORD_PATH = Path("zephyr") / "tessera_version.json"
# Directory of the named copies, in the sysbuild build directory.
IMAGES_DIRECTORY = "images"
# Files of a sysbuild build that are copied, from the build directory, with the suffix of their
# copy: those of the application (the merged image of the device among them), then those of MCUboot.
APPLICATION_FILES = {
    "{application}/zephyr/zephyr.signed.bin": ".bin",
    "dfu_application.zip": ".zip",
    "merged_*.hex": "_merged.hex",
    "app_provision.hex": "_provision.hex",
}
MCUBOOT_FILES = {
    "signed_by_mcuboot_and_b0_mcuboot.bin": "_s0.bin",
    "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin": "_s1.bin",
    "dfu_mcuboot.zip": ".zip",
}
MCUBOOT_IMAGE = "mcuboot"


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


@dataclass(frozen=True)
class ImageInformation:
    """The version information of one image of a build."""

    # A key of IMAGES
    image: str
    version: Version
    identity: Identity
    # Security counter of an application, firmware version of MCUboot
    counter: int
    release: bool
    hardware_revision: int
    # A key of SIGNING_KEYS
    signing_keys: str

    def flags(self) -> list[str]:
        """The names of the flags of the version information."""
        flags = []
        if self.identity.dirty:
            flags.append(FLAG_DIRTY)
        if self.release:
            flags.append(FLAG_RELEASE)
        if self.identity.commit is None:
            flags.append(FLAG_NO_COMMIT)
        return flags


def read_signing_keys(record: Path | None) -> str:
    """The class of the signing keys of a build: the verdict of the record of the key check, none
    without a record (a build without sysbuild)."""
    if record is None or not record.is_file():
        return NO_SIGNING_KEYS
    try:
        verdict = json.loads(record.read_text(encoding="utf-8"))[VERDICT_KEY]
    except (OSError, ValueError, KeyError) as error:
        raise VersionError(f"{record}: no verdict of the key check ({error})") from error
    if verdict not in SIGNING_KEYS:
        raise VersionError(f"{record}: verdict {verdict!r} of the key check is not a key class")
    return verdict


def image_information(
    image: str,
    version: Version,
    identity: Identity,
    counter: int | None,
    release: bool,
    hardware_revision: int,
    signing_keys: str,
) -> ImageInformation:
    """The version information of an image; an application without a counter takes its security
    counter, an MCUboot without one (no b0) has 0."""
    if counter is None:
        counter = version.security_counter() if image == APPLICATION_IMAGE else 0
    if not 0 <= counter <= COUNTER_MAXIMUM:
        raise VersionError(f"counter {counter} does not fit 32 bits")
    if not 0 <= hardware_revision <= HARDWARE_REVISION_MAXIMUM:
        raise VersionError(f"hardware revision {hardware_revision} is not 0 to 7")
    return ImageInformation(
        image=image,
        version=version,
        identity=identity,
        counter=counter,
        release=release,
        hardware_revision=hardware_revision,
        signing_keys=signing_keys,
    )


def generated_source(information: ImageInformation) -> str:
    """The C source of the version information of an image."""
    flags = " | ".join(information.flags()) or "0U"
    version = information.version
    identity = information.identity
    return f"""/*
 * Generated by scripts/firmware_version.py: do not edit.
 */

#include <zephyr/toolchain.h>

#include <tessera/version.h>

#include "version_image_info.h"

/* Version information of this image (docs/versioning.md), at VERSION_INFO_OFFSET of the image on
 * the microcontroller (version_info.ld).
 */
#ifdef CONFIG_TESSERA_VERSION_INFO_IN_ROM_START
Z_GENERIC_SECTION(.tessera_version_info)
#endif
__used const struct version_info version_image_info = {{
	.magic = VERSION_INFO_MAGIC,
	.layout = VERSION_INFO_LAYOUT,
	.image = {IMAGES[information.image]},
	.version = {version.version}U,
	.subversion = {version.subversion}U,
	.revision = {version.revision}U,
	.flags = {flags},
	.counter = 0x{information.counter:08x}U,
	.commit_date = {identity.commit_date}U,
	.commit = 0x{identity.commit_word():08x}U,
	.signing_keys = {SIGNING_KEYS[information.signing_keys]},
	.hardware_revision = {information.hardware_revision}U,
	.branch = "{identity.branch}",
}};
"""


def record(information: ImageInformation) -> dict:
    """The record of the version information of an image, for host tools and tests."""
    version = information.version
    identity = information.identity
    return {
        "image": information.image,
        "version": version.version,
        "subversion": version.subversion,
        "revision": version.revision,
        "tweak": version.tweak,
        "counter": information.counter,
        "release": information.release,
        "hardware_revision": information.hardware_revision,
        "signing_keys": information.signing_keys,
        "commit": identity.commit,
        "commit_date": identity.commit_date,
        "branch": identity.branch,
        "dirty": identity.dirty,
    }


def write_if_changed(path: Path, text: str) -> None:
    """Write the file unless it already holds the text: an unchanged file keeps its date, so the
    build does not compile it again."""
    if path.is_file() and path.read_text(encoding="utf-8") == text:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def read_record(path: Path) -> dict:
    """The record of the version information of an image, written by the generate command."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise VersionError(f"{path}: no record of the version information ({error})") from error


def record_version(record: dict) -> str:
    """The version of a record, "version.subversion.revision"."""
    return f"{record['version']}.{record['subversion']}.{record['revision']}"


def record_commit_day(record: dict) -> str:
    """The day of the commit of a record, in the format of the names."""
    day = datetime.datetime.fromtimestamp(record["commit_date"], datetime.UTC)
    return day.strftime(NAME_DATE_FORMAT)


def image_name(prefix: str, record: dict, official: bool, mcuboot_version: int | None) -> str:
    """The name of the files of an image, without suffix (docs/versioning.md).

    Development: prefix, branch, version, MCUboot version, commit date, commit, build type and
    dirty. Official: prefix, v and version, MCUboot version, commit date and commit. A build
    without a commit has no branch, date or commit.
    """
    parts = [prefix]
    if official:
        if record["commit"] is None or record["dirty"]:
            raise VersionError("an official image comes from a clean commit")
        parts.append(f"v{record_version(record)}")
    else:
        if record["commit"] is not None:
            parts.append(record["branch"] or DETACHED_BRANCH_NAME)
        parts.append(record_version(record))
    if mcuboot_version is not None:
        parts.append(f"b{mcuboot_version}")
    if record["commit"] is not None:
        parts.append(record_commit_day(record))
        parts.append(record["commit"][:COMMIT_PREFIX_LENGTH])
    if not official:
        parts.append(RELEASE_NAME if record["release"] else DEBUG_NAME)
        if record["dirty"]:
            parts.append(DIRTY_NAME)
    return NAME_SEPARATOR.join(parts)


def find_build_file(build_directory: Path, pattern: str) -> Path | None:
    """The file of the build that matches a pattern, None when there is none."""
    matches = sorted(build_directory.glob(pattern))
    if len(matches) > 1:
        raise VersionError(f"{build_directory}: several files match {pattern}")
    return matches[0] if matches else None


def name_images(
    build_directory: Path,
    output_directory: Path,
    official: bool = False,
    application: str = "app",
) -> list[Path]:
    """Copy the images of a sysbuild build under their names into an output directory, emptied
    first; returns the copies. A file that the build lacks, as MCUboot in a build without it, is
    left out."""
    application_record = read_record(build_directory / application / RECORD_PATH)
    application_name = image_name(APPLICATION_NAME_PREFIX, application_record, official, None)
    groups = [(APPLICATION_FILES, application_name)]
    mcuboot_record_path = build_directory / MCUBOOT_IMAGE / RECORD_PATH
    if mcuboot_record_path.is_file():
        mcuboot_record = read_record(mcuboot_record_path)
        mcuboot_version = mcuboot_record["counter"]
        mcuboot_name = image_name(MCUBOOT_NAME_PREFIX, mcuboot_record, official, mcuboot_version)
        groups.append((MCUBOOT_FILES, mcuboot_name))
    shutil.rmtree(output_directory, ignore_errors=True)
    output_directory.mkdir(parents=True)
    copies = []
    for files, name in groups:
        for pattern, suffix in files.items():
            source = find_build_file(build_directory, pattern.format(application=application))
            if source is None:
                continue
            copy = output_directory / f"{name}{suffix}"
            shutil.copyfile(source, copy)
            copies.append(copy)
    return copies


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
    generate = commands.add_parser("generate", help="generate the version information of an image")
    generate.add_argument("--version-file", type=Path, default=VERSION_FILE, help="version file")
    generate.add_argument(
        "--repository", type=Path, default=REPOSITORY_ROOT, help="root of the working tree"
    )
    generate.add_argument("--image", choices=IMAGES, required=True, help="image of the build")
    generate.add_argument(
        "--counter",
        type=int,
        help="firmware version of MCUboot (default: the security counter of an application)",
    )
    generate.add_argument("--release", action="store_true", help="release build")
    generate.add_argument(
        "--hardware-revision", type=int, required=True, help="hardware revision of the image"
    )
    generate.add_argument(
        "--signing-keys-record", type=Path, help="signing_keys.json of the key check of sysbuild"
    )
    generate.add_argument("--source", type=Path, required=True, help="C source to write")
    generate.add_argument("--record", type=Path, required=True, help="JSON record to write")
    name = commands.add_parser(
        "name-images", help="copy the images of a sysbuild build under their names"
    )
    name.add_argument(
        "--build-directory", type=Path, required=True, help="sysbuild build directory"
    )
    name.add_argument(
        "--output-directory",
        type=Path,
        help=f"directory of the copies, emptied first (default: {IMAGES_DIRECTORY}/ of the build)",
    )
    name.add_argument("--official", action="store_true", help="official names of a release")
    name.add_argument("--application", default="app", help="name of the application image")
    return parser.parse_args(arguments)


def main(arguments: list[str] | None = None) -> int:
    """Run the command; 1 when the version or the identity cannot be read."""
    options = parse_arguments(arguments)
    if options.command == "name-images":
        output = options.output_directory or options.build_directory / IMAGES_DIRECTORY
        try:
            copies = name_images(
                options.build_directory, output, options.official, options.application
            )
        except VersionError as error:
            print(f"firmware_version: {error}", file=sys.stderr)
            return 1
        for copy in copies:
            print(copy)
        return 0
    try:
        version = read_version(options.version_file)
        identity = read_identity(options.repository)
        if options.command == "generate":
            information = image_information(
                options.image,
                version,
                identity,
                options.counter,
                options.release,
                options.hardware_revision,
                read_signing_keys(options.signing_keys_record),
            )
            write_if_changed(options.source, generated_source(information))
            write_if_changed(options.record, json.dumps(record(information), indent=2) + "\n")
            return 0
    except VersionError as error:
        print(f"firmware_version: {error}", file=sys.stderr)
        return 1
    print(describe(version, identity))
    return 0


if __name__ == "__main__":
    sys.exit(main())
