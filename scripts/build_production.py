#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build a production release of the badge, signed with the production keys, and check it.

Run it on the offline signing machine, in the development container, from the repository root,
on a clean checkout of a release tag, with the production keys decrypted to a tmpfs directory
(docs/key_management.md):

    test-python scripts/build_production.py --keys /run/tessera-keys

The keys directory holds the key files under the names of keys/dev/, the private keys of the keys
that sign only:

    b0_signing_private.pem         b0_reserve_1_public.pem      b0_reserve_2_public.pem
    mcuboot_signing_private.pem    mcuboot_signing_public.pem
    mcuboot_reserve_1_public.pem   mcuboot_reserve_2_public.pem

After a compromise, --b0-signing-key or --mcuboot-signing-key 1 or 2 signs with a reserve key,
whose private key then comes out of its own custody (<name>_reserve_<n>_private.pem).

Steps:
1. The checkout is clean and its commit carries the tag of its version, v and the version of
   app/VERSION, for example v0.1.1 (--rehearsal builds any clean commit, for a rehearsal of the
   procedure: the record says so).
2. The keys pass scripts/check_signing_keys.py with --production: no development key.
3. Pristine release build (FILE_SUFFIX=release) with the keys, given to sysbuild in a
   configuration file of a temporary directory (production_keys.conf: the paths of the keys only).
   The keys directory can be mounted read-only. The images carry no branch (TESSERA_BRANCH empty).
4. Checks of the output: the key check of the build found production keys, the build checks of
   tests/build pass, the application and the MCUboot update package verify with the MCUboot key
   that signed them, S0 and S1 carry the b0 key that signed them, and the provision data holds the
   b0 public keys in order.
5. The files to publish or to program, under their official names (docs/versioning.md), with
   SHA256SUMS and release_record.json, in release/ of the build directory. The record holds the
   commit, the tag, the versions, the keys (their public key hashes), the files, and a digest of
   each MCUboot: its unsigned binary with its version information cleared.
6. With --previous-record, the record of the previous release: an MCUboot that changed needs a
   higher firmware version (SB_CONFIG_TESSERA_MCUBOOT_VERSION), or b0 may keep the old one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import check_signing_keys
import firmware_version
import make_boot_test_images
from cryptography.hazmat.primitives import serialization

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUILD_DIRECTORY = REPOSITORY_ROOT / "build" / "production"
BOARD = "tessera/nrf52840"
APPLICATION_DIRECTORY = "app"
# Signing keys: the signing key (0) and the two reserve keys
KEY_INDEXES = (0, 1, 2)
KEY_NAMES = {0: "signing", 1: "reserve_1", 2: "reserve_2"}
CONFIGURATION_FILE_NAME = "production_keys.conf"
SIGNING_KEYS_RECORD = "signing_keys.json"
RELEASE_RECORD = "release_record.json"
CHECKSUMS = "SHA256SUMS"
# Directory of the release in the build directory: the files under their official names
RELEASE_DIRECTORY = "release"
# Tag of a release: v and its version
TAG_PREFIX = "v"
# The images of a production release carry no branch.
BRANCH_ENVIRONMENT = {firmware_version.BRANCH_ENVIRONMENT: ""}
# MCUboot images of a build, for S0 and S1: their unsigned binary starts at the start of their slot
MCUBOOT_IMAGES = {"s0": "mcuboot", "s1": "mcuboot_s1_variant"}
# Version information of an image (struct version_info of include/tessera/version.h): its offset
# from the start of the code, and its size
VERSION_INFO_OFFSET = 0x100
VERSION_INFO_SIZE = 60
# Validation data of b0 at the end of a signed MCUboot image: magic words (12 bytes), firmware
# address (4), firmware hash (32), then the public key (64: X then Y)
VALIDATION_PUBLIC_KEY_OFFSET = 48
PUBLIC_KEY_SIZE = 64
# Provision data of b0: S0 address, S1 address, number of keys, then for each key an invalidation
# token (4 bytes) and the first 16 bytes of the SHA-256 of its public key (X then Y)
PROVISION_HEADER_FORMAT = "<III"
PROVISION_TOKEN_SIZE = 4
PROVISION_KEY_HASH_SIZE = 16
# Files of the release, in the build directory
RELEASE_FILES = (
    "merged_tessera_nrf52840.hex",
    "app_provision.hex",
    "dfu_application.zip",
    "dfu_mcuboot.zip",
    "app/zephyr/zephyr.signed.bin",
    "signed_by_mcuboot_and_b0_mcuboot.bin",
    "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin",
)
# Python of the nRF Connect SDK, which runs imgtool with its dependencies
SDK_PYTHON = "python3"
MCUBOOT_UPDATE_PACKAGES = (
    "signed_by_mcuboot_and_b0_mcuboot.bin",
    "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin",
)


class ProductionBuildError(Exception):
    """A step of the production build failed: nothing must be published."""


@dataclass(frozen=True)
class ProductionKeys:
    """The key files of a production build."""

    b0_signing: Path
    b0_public: list[Path]
    mcuboot_signing: Path
    mcuboot_verification: list[Path]
    # Public key of mcuboot_signing, one of mcuboot_verification
    mcuboot_signing_public: Path


def key_file(directory: Path, bootloader: str, index: int, kind: str) -> Path:
    """The path of a key file of the keys directory, under the names of keys/dev/."""
    return directory / f"{bootloader}_{KEY_NAMES[index]}_{kind}.pem"


def production_keys(directory: Path, b0_index: int, mcuboot_index: int) -> ProductionKeys:
    """The key files of the build. b0 provisions the key that signs and the keys after it, as the
    SDK writes them for new devices; MCUboot builds in its three keys in their fixed order."""
    keys = ProductionKeys(
        b0_signing=key_file(directory, "b0", b0_index, "private"),
        b0_public=[
            key_file(directory, "b0", index, "public") for index in KEY_INDEXES if index > b0_index
        ],
        mcuboot_signing=key_file(directory, "mcuboot", mcuboot_index, "private"),
        mcuboot_verification=[
            key_file(directory, "mcuboot", index, "public") for index in KEY_INDEXES
        ],
        mcuboot_signing_public=key_file(directory, "mcuboot", mcuboot_index, "public"),
    )
    missing = [
        path
        for path in (
            keys.b0_signing,
            *keys.b0_public,
            keys.mcuboot_signing,
            *keys.mcuboot_verification,
        )
        if not path.is_file()
    ]
    if missing:
        names = ", ".join(path.name for path in missing)
        raise ProductionBuildError(f"missing key files in {directory}: {names}")
    return keys


def run(
    command: list[str | Path],
    directory: Path = REPOSITORY_ROOT,
    capture: bool = True,
    environment: dict[str, str] | None = None,
) -> str:
    """Run a command, return its standard output, or ProductionBuildError. Without capture its
    output goes to the terminal, and the returned output is empty. The environment variables given
    are added to those of the script."""
    result = subprocess.run(
        [str(item) for item in command],
        cwd=directory,
        capture_output=capture,
        text=True,
        check=False,
        env={**os.environ, **environment} if environment else None,
    )
    if result.returncode != 0:
        output = f"{result.stdout}{result.stderr}" if capture else ""
        raise ProductionBuildError(f"{' '.join(str(item) for item in command)} failed\n{output}")
    return result.stdout or ""


def release_tag(version_file: Path) -> str:
    """The tag of the release of a version file: v and its version."""
    try:
        return TAG_PREFIX + firmware_version.read_version(version_file).text()
    except firmware_version.VersionError as error:
        raise ProductionBuildError(str(error)) from error


def check_checkout(repository: Path, rehearsal: bool, tag: str) -> tuple[str, str | None]:
    """The commit and the tag of a clean checkout whose commit carries the tag of its version; a
    commit without it in a rehearsal only."""
    if run(["git", "status", "--porcelain"], repository).strip():
        raise ProductionBuildError("the checkout has changes: build a clean checkout of a tag")
    commit = run(["git", "rev-parse", "HEAD"], repository).strip()
    tags = run(["git", "tag", "--points-at", "HEAD"], repository).split()
    if tag in tags:
        return commit, tag
    if not rehearsal:
        raise ProductionBuildError(
            f"commit {commit} has no tag {tag}, the version of app/VERSION: a production release "
            "is built from the tag of its version"
        )
    return commit, None


def check_keys_directory(directory: Path, repository: Path) -> None:
    """The keys directory exists and lies outside the repository, which production keys never
    enter."""
    if not directory.is_dir():
        raise ProductionBuildError(f"{directory} is not a directory")
    if check_signing_keys.inside(directory, repository):
        raise ProductionBuildError(
            f"{directory} is inside the repository: keep the keys outside it"
        )


def configuration(keys: ProductionKeys) -> str:
    """The sysbuild configuration of the keys, which overrides the development keys."""
    b0_public = ",".join(str(path) for path in keys.b0_public)
    verification = ",".join(str(path) for path in keys.mcuboot_verification)
    return (
        "# Production keys, written by scripts/build_production.py for one build.\n"
        f'SB_CONFIG_SECURE_BOOT_SIGNING_KEY_FILE="{keys.b0_signing}"\n'
        f'SB_CONFIG_SECURE_BOOT_PUBLIC_KEY_FILES="{b0_public}"\n'
        f'SB_CONFIG_BOOT_SIGNATURE_KEY_FILE="{keys.mcuboot_signing}"\n'
        f'SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES="{verification}"\n'
    )


def check_keys_for_production(keys: ProductionKeys) -> None:
    """The keys pass the key check with --production, before anything is built."""
    status = check_signing_keys.main(
        [
            "--build-type",
            "release",
            "--production",
            "--b0-signing-key",
            str(keys.b0_signing),
            "--b0-public-keys",
            ",".join(str(path) for path in keys.b0_public),
            "--mcuboot-signing-key",
            str(keys.mcuboot_signing),
            "--mcuboot-verification-keys",
            ",".join(str(path) for path in keys.mcuboot_verification),
            "--mcuboot-key-revocation",
        ]
    )
    if status != 0:
        raise ProductionBuildError("the keys are refused for production (see above)")


def public_key_point(path: Path) -> bytes:
    """The public key of a key file as b0 stores it: X then Y, 32 bytes each."""
    data = path.read_bytes()
    if check_signing_keys.PRIVATE_KEY_MARKER in data:
        public_key = serialization.load_pem_private_key(data, password=None).public_key()
    else:
        public_key = serialization.load_pem_public_key(data)
    point = public_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return point[1:]


def check_record(build_directory: Path) -> dict:
    """The key check of the build found production keys; returns its record."""
    path = build_directory / SIGNING_KEYS_RECORD
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ProductionBuildError(f"{path}: no record of the key check ({error})") from error
    if record.get("build_type") != "release" or record.get("verdict") != "production":
        raise ProductionBuildError(f"{path}: the build was not checked as a production release")
    return record


def check_mcuboot_signatures(build_directory: Path, keys: ProductionKeys) -> None:
    """The application and the MCUboot update packages verify with the key that signed them."""
    imgtool = make_boot_test_images.imgtool(build_directory)
    images = [build_directory / "app" / "zephyr" / "zephyr.signed.bin"]
    images += [build_directory / name for name in MCUBOOT_UPDATE_PACKAGES]
    for image in images:
        run([SDK_PYTHON, imgtool, "verify", "-k", keys.mcuboot_signing_public, image])


def check_b0_signatures(build_directory: Path, keys: ProductionKeys) -> None:
    """MCUboot in S0 and S1 carries the b0 public key of the signing key (b0 checks the signature
    against it; the build verified the signature when it signed)."""
    expected = public_key_point(keys.b0_signing)
    for slot in make_boot_test_images.read_slots(build_directory):
        image = make_boot_test_images.read_hex(slot.signed_hex)
        start = image.maxaddr() + 1 - make_boot_test_images.VALIDATION_DATA_SIZE
        stored = image.tobinstr(
            start=start + VALIDATION_PUBLIC_KEY_OFFSET,
            size=PUBLIC_KEY_SIZE,
        )
        if stored != expected:
            raise ProductionBuildError(f"{slot.signed_hex.name}: not signed with the b0 key")


def provision_key_hashes(build_directory: Path) -> list[bytes]:
    """The key hashes of the provision data, in order."""
    image = make_boot_test_images.read_hex(build_directory / "app_provision.hex")
    data = image.tobinstr()
    _, _, count = struct.unpack_from(PROVISION_HEADER_FORMAT, data)
    hashes = []
    offset = struct.calcsize(PROVISION_HEADER_FORMAT)
    for _ in range(count):
        offset += PROVISION_TOKEN_SIZE
        hashes.append(data[offset : offset + PROVISION_KEY_HASH_SIZE])
        offset += PROVISION_KEY_HASH_SIZE
    return hashes


def check_provision(build_directory: Path, keys: ProductionKeys) -> None:
    """The provision data holds the hashes of the b0 public keys: the signing key, then the
    others, in order."""
    expected = [
        hashlib.sha256(public_key_point(path)).digest()[:PROVISION_KEY_HASH_SIZE]
        for path in (keys.b0_signing, *keys.b0_public)
    ]
    if provision_key_hashes(build_directory) != expected:
        raise ProductionBuildError("the provision data does not hold the b0 keys of the build")


def mcuboot_digest(image_directory: Path) -> str:
    """Digest of an MCUboot image: the SHA-256 of its unsigned binary with its version information
    cleared. The build is reproducible, so an MCUboot built from the same sources has the same
    digest in every release, whatever its version information."""
    configuration = make_boot_test_images.read_configuration_of(image_directory)
    binary = bytearray(make_boot_test_images.read_binary(image_directory / "zephyr" / "zephyr.bin"))
    offset = int(configuration["CONFIG_ROM_START_OFFSET"], 0) + VERSION_INFO_OFFSET
    if offset + VERSION_INFO_SIZE > len(binary):
        raise ProductionBuildError(f"{image_directory}: no version information")
    binary[offset : offset + VERSION_INFO_SIZE] = bytes(VERSION_INFO_SIZE)
    return hashlib.sha256(binary).hexdigest()


def mcuboot_identity(build_directory: Path) -> dict:
    """The firmware version of MCUboot and the digest of each of its images, S0 and S1."""
    record = firmware_version.read_record(
        build_directory / MCUBOOT_IMAGES["s0"] / firmware_version.RECORD_PATH
    )
    return {
        "version": record["counter"],
        "digests": {
            slot: mcuboot_digest(build_directory / image) for slot, image in MCUBOOT_IMAGES.items()
        },
    }


def check_mcuboot_version(mcuboot: dict, previous_record: dict | None) -> bool | None:
    """Compare MCUboot with the one of the previous release: whether it changed, None without a
    previous release. An MCUboot that changed needs a higher firmware version: b0 boots the higher
    version, S0 when both are equal, so an update with the same version may never start."""
    if previous_record is None:
        return None
    previous = previous_record.get("mcuboot")
    if previous is None:
        raise ProductionBuildError(
            "the previous record has no MCUboot: not a record of this script"
        )
    changed = mcuboot["digests"] != previous["digests"]
    if mcuboot["version"] < previous["version"]:
        raise ProductionBuildError(
            f"MCUboot version {mcuboot['version']} is lower than {previous['version']} of the "
            "previous release: b0 refuses it"
        )
    if changed and mcuboot["version"] == previous["version"]:
        raise ProductionBuildError(
            f"MCUboot changed since the previous release but keeps version {mcuboot['version']}: "
            "raise SB_CONFIG_TESSERA_MCUBOOT_VERSION (docs/versioning.md)"
        )
    if not changed and mcuboot["version"] > previous["version"]:
        print(
            f"warning: MCUboot did not change but its version rose to {mcuboot['version']}: "
            "an MCUboot update spends a slot of the counter of b0",
            file=sys.stderr,
        )
    return changed


def read_previous_record(path: Path | None) -> dict | None:
    """The record of the previous release, None without one."""
    if path is None:
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise ProductionBuildError(f"{path}: not a release record ({error})") from error


def write_release_record(
    build_directory: Path,
    commit: str,
    tag: str | None,
    signing_keys_record: dict,
    previous_record: dict | None = None,
) -> Path:
    """The files of the release under their official names, with SHA256SUMS and
    release_record.json, in release/ of the build directory; returns that directory."""
    for name in RELEASE_FILES:
        if not (build_directory / name).is_file():
            raise ProductionBuildError(f"{build_directory / name}: missing from the build")
    release_directory = build_directory / RELEASE_DIRECTORY
    try:
        copies = firmware_version.name_images(build_directory, release_directory, official=True)
        application = firmware_version.read_record(
            build_directory / APPLICATION_DIRECTORY / firmware_version.RECORD_PATH
        )
    except firmware_version.VersionError as error:
        raise ProductionBuildError(str(error)) from error
    checksums = {copy.name: hashlib.sha256(copy.read_bytes()).hexdigest() for copy in copies}
    (release_directory / CHECKSUMS).write_text(
        "".join(f"{digest}  {name}\n" for name, digest in checksums.items()), encoding="utf-8"
    )
    mcuboot = mcuboot_identity(build_directory)
    mcuboot["changed"] = check_mcuboot_version(mcuboot, previous_record)
    record = {
        "commit": commit,
        "tag": tag,
        "rehearsal": tag is None,
        "version": firmware_version.record_version(application),
        "mcuboot": mcuboot,
        "keys": signing_keys_record["keys"],
        "files": checksums,
    }
    (release_directory / RELEASE_RECORD).write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )
    return release_directory


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    """The command-line arguments."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--keys", type=Path, required=True, help="directory of the decrypted production keys"
    )
    parser.add_argument(
        "--b0-signing-key",
        type=int,
        choices=KEY_INDEXES,
        default=0,
        help="key that signs MCUboot: 0, the signing key, or a reserve key (default: 0)",
    )
    parser.add_argument(
        "--mcuboot-signing-key",
        type=int,
        choices=KEY_INDEXES,
        default=0,
        help="key that signs the application: 0, the signing key, or a reserve key (default: 0)",
    )
    parser.add_argument(
        "--build-directory",
        type=Path,
        default=DEFAULT_BUILD_DIRECTORY,
        help="build directory, built from scratch (default: build/production)",
    )
    parser.add_argument(
        "--rehearsal",
        action="store_true",
        help="build a clean commit without a tag, to rehearse the procedure",
    )
    parser.add_argument(
        "--previous-record",
        type=Path,
        help="release_record.json of the previous release, to check the version of MCUboot",
    )
    return parser.parse_args(arguments)


def build(build_directory: Path, keys: ProductionKeys) -> None:
    """Pristine release build with the keys."""
    with tempfile.TemporaryDirectory() as temporary_directory:
        configuration_path = Path(temporary_directory) / CONFIGURATION_FILE_NAME
        configuration_path.write_text(configuration(keys), encoding="utf-8")
        run(
            [
                "west",
                "build",
                "--pristine",
                "always",
                "-b",
                BOARD,
                "-d",
                build_directory,
                APPLICATION_DIRECTORY,
                "--",
                "-DFILE_SUFFIX=release",
                f"-DSB_EXTRA_CONF_FILE={configuration_path}",
            ],
            capture=False,
            environment=BRANCH_ENVIRONMENT,
        )


def main(arguments: list[str] | None = None) -> int:
    """Build and check a production release; see the module documentation."""
    options = parse_arguments(arguments)
    keys_directory = options.keys.resolve()
    build_directory = options.build_directory.resolve()
    try:
        print("=== checkout")
        expected_tag = release_tag(REPOSITORY_ROOT / APPLICATION_DIRECTORY / "VERSION")
        commit, tag = check_checkout(REPOSITORY_ROOT, options.rehearsal, expected_tag)
        print(f"commit {commit}, tag {tag or 'none (rehearsal)'}")
        previous_record = read_previous_record(options.previous_record)
        print("=== keys")
        check_keys_directory(keys_directory, REPOSITORY_ROOT)
        keys = production_keys(keys_directory, options.b0_signing_key, options.mcuboot_signing_key)
        check_keys_for_production(keys)
        print("=== build")
        build(build_directory, keys)
        print("=== checks")
        signing_keys_record = check_record(build_directory)
        run(
            [
                sys.executable,
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "tests/build",
                f"--release-build={build_directory}",
            ]
        )
        check_mcuboot_signatures(build_directory, keys)
        check_b0_signatures(build_directory, keys)
        check_provision(build_directory, keys)
        print("=== release")
        release_directory = write_release_record(
            build_directory, commit, tag, signing_keys_record, previous_record
        )
    except (ProductionBuildError, make_boot_test_images.BootImageError) as error:
        print(f"production build failed: {error}", file=sys.stderr)
        return 1
    print(f"production release in {release_directory}, with {CHECKSUMS} and {RELEASE_RECORD}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
