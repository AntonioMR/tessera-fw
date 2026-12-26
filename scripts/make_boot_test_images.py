#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Make the images that the boot-chain tests program over the merged image of a build.

Input: a tessera/nrf52840 sysbuild build directory (b0, MCUboot in slots S0 and S1, the
application). The images are signed as the build signs them, with the signing tools of the nRF
Connect SDK: for b0 with its bootloader scripts and the keys of keys/dev/, for MCUboot with
imgtool and the key that the build signs the application with. Every image covers its whole slot,
the space after the image erased (0xFF): the validation data or the trailer of the image programmed
before cannot stay behind it.

Images, in the output directory (default: <build>/boot-test-images):

MCUboot images verified by b0 (slots S0 and S1)
  mcuboot_s0_tampered.hex      signed MCUboot of S0 with one byte of its code inverted
  mcuboot_s1_tampered.hex      signed MCUboot of S1 with one byte of its code inverted
  mcuboot_s0_unsigned.hex      MCUboot of S0 without validation data
  mcuboot_s0_wrong_key.hex     MCUboot of S0 signed with a new key, not provisioned
  mcuboot_s0_reserve_key_1.hex MCUboot of S0 signed with the first reserve key of b0 (keys/dev/)
  s1_erased.hex                slot S1 erased

Every application image carries a security counter derived from its version, as the build signs
it (imgtool --security-counter auto), unless its name says otherwise. MCUboot refuses an
application whose counter is lower than the stored one.

An image of another version than the build carries that version in its version information too
(struct version_info of include/tessera/version.h), as a build of that version would: an
application one revision above, its version and security counter; the MCUboot update, its firmware
version.

Application images verified by MCUboot (primary slot)
  application_tampered.hex     signed application with one byte of its code inverted
  application_unsigned.hex     application without the MCUboot header and signature
  application_wrong_key.hex    application signed with a new key, none of the keys of MCUboot
  application_newer.hex        signed application, revision one above the build: its first boot
                               raises the security counter, as an upload of serial recovery does
  application_older.hex        the signed application of the build: older than
                               application_newer.hex
  application_without_security_counter.hex
                               application of the build signed without a security counter
  application_reserve_key_1.hex
                               application of the build signed with the first reserve key of
                               MCUboot (keys/dev/): its first boot revokes the signing key
  application_reserve_key_2.hex
                               the same, signed with the second reserve key: revokes the first
  application_full_size.hex    signed application of the build padded with erased bytes, so that
                               the signed image, its TLVs included, fills the largest application
                               image (the primary slot without the space that the build reserves at
                               its end for the swap and the trailer): the longest verification of
                               MCUboot, for the boot time

Updates (secondary slot), marked for installation at the next boot
  application_update.hex           signed application, revision one above the build, on trial
                                   (test): its counter is stored only once it is confirmed
  application_update_wrong_key.hex the same update, signed with a new key
  application_update_permanent.hex the same update, installed permanently (confirmed): the swap
                                   raises the security counter
  application_downgrade.hex        the application of the build, on trial: older than the
                                   update once the update is installed
  application_update_reserve_key_1.hex
                                   the update, on trial, signed with the first reserve key of
                                   MCUboot: revokes the signing key once it is confirmed
  mcuboot_update.hex               MCUboot for slot S1, the slot that does not run, with a
                                   firmware version one above the build: signed for b0, then
                                   for MCUboot, like an MCUboot update package. b0 boots S0
                                   when both slots hold the same version

Uploads in recovery mode (binary files, written by serial recovery into the primary slot)
  application_recovery.bin           signed application, revision one above the build
  application_recovery_wrong_key.bin the same application, signed with a new key
  application_recovery_older.bin     the application of the build: older than
                                     application_newer.hex
  application_recovery_reserve_key_1.bin
                                     the upload, signed with the first reserve key of MCUboot

Versions of the images (a Robot Framework variable file, for the system suites)
  versions.py                  BUILD_VERSION and BUILD_SECURITY_COUNTER of the application of the
                               build, NEWER_VERSION and NEWER_SECURITY_COUNTER of the application
                               images one revision above, MCUBOOT_FIRMWARE_VERSION of the MCUboot
                               of the build and MCUBOOT_UPDATE_FIRMWARE_VERSION of
                               mcuboot_update.hex

Runs with the Python of the nRF Connect SDK toolchain (intelhex, cryptography), in the
development container.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from intelhex import IntelHex
from report_footprint import FootprintError, load_devicetree, node_region, read_configuration

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
B0_SIGNING_KEY = REPOSITORY_ROOT / "keys" / "dev" / "b0_signing_private.pem"
B0_RESERVE_KEY = REPOSITORY_ROOT / "keys" / "dev" / "b0_reserve_1_private.pem"
# Reserve keys of MCUboot, in the order of its verification keys (after the signing key)
MCUBOOT_RESERVE_KEYS = (
    REPOSITORY_ROOT / "keys" / "dev" / "mcuboot_reserve_1_private.pem",
    REPOSITORY_ROOT / "keys" / "dev" / "mcuboot_reserve_2_private.pem",
)

# Validation data appended to an image signed for b0 (ECDSA P-256): magic words (3 x 4 bytes),
# firmware address (4), firmware hash (32), public key (64), signature (64).
VALIDATION_DATA_SIZE = 176
MAGIC_WORD_COUNT = 3
FW_INFO_MAGIC_COMMON = 0x281EE6DE
# Firmware version in the fw_info structure that b0 reads: after the magic words, the total size
# and the size.
FW_INFO_VERSION_OFFSET = 20
ERASED_BYTE = 0xFF

# MCUboot image header: magic, load address, header size, protected TLV size, image size, flags,
# version (major, minor, revision, build number).
IMAGE_HEADER_FORMAT = "<IIHHIIBBHI"
IMAGE_MAGIC = 0x96F3B83D
# Write alignment given to imgtool, as the build signs.
IMAGE_ALIGNMENT = 4
# Security counter of the application images, derived from the version, as the build signs
# (app/Kconfig): major << 24 + minor << 16 + revision.
SECURITY_COUNTER_FROM_VERSION = "auto"
SECURITY_COUNTER_MAJOR_SHIFT = 24
SECURITY_COUNTER_MINOR_SHIFT = 16

# Version information of an image (struct version_info of include/tessera/version.h), at
# VERSION_INFO_OFFSET from the start of its code. Its first fields, the ones the test images change:
# magic, layout, image, version, subversion, revision, flags, counter.
VERSION_INFO_OFFSET = 0x100
VERSION_INFO_MAGIC = 0x56534554
VERSION_INFO_HEAD_FORMAT = "<IBBBBHHI"
# Robot Framework variable file with the versions of the images, in the output directory
VERSIONS_FILE = "versions.py"


class BootImageError(Exception):
    """An input of the build is missing or not as expected."""


@dataclass
class Partition:
    """A flash partition: its devicetree label and its place in the flash."""

    name: str
    address: int
    size: int


@dataclass
class Slot(Partition):
    """An MCUboot slot of b0, with the MCUboot images built for it."""

    unsigned_hex: Path
    signed_hex: Path


# Writes an image as the whole content of a partition, under a file name.
ImageWriter = Callable[[IntelHex, Partition, str], None]


@dataclass(frozen=True)
class VersionInformation:
    """The fields of the version information of an image that the test images change."""

    version: int
    subversion: int
    revision: int
    # Application: its security counter. MCUboot: its firmware version, which b0 checks.
    counter: int

    def text(self) -> str:
        """The version as version.subversion.revision, as the application logs it."""
        return f"{self.version}.{self.subversion}.{self.revision}"


def application_version_information(
    version: int, subversion: int, revision: int
) -> VersionInformation:
    """The version information of an application version, with the security counter that imgtool
    --security-counter auto derives from it."""
    counter = (
        (version << SECURITY_COUNTER_MAJOR_SHIFT)
        + (subversion << SECURITY_COUNTER_MINOR_SHIFT)
        + revision
    )
    return VersionInformation(version, subversion, revision, counter)


@dataclass
class ImageHeader:
    """The fields of an MCUboot image header that the test images use."""

    header_size: int
    image_size: int
    major: int
    minor: int
    revision: int
    build_number: int

    def version(self) -> str:
        """The version in the format of imgtool: major.minor.revision+build."""
        return f"{self.major}.{self.minor}.{self.revision}+{self.build_number}"

    def next_revision(self) -> str:
        """The version with the revision one above."""
        return f"{self.major}.{self.minor}.{self.revision + 1}+{self.build_number}"

    def version_information(self) -> VersionInformation:
        """The version information of the application signed with this header."""
        return application_version_information(self.major, self.minor, self.revision)

    def next_revision_information(self) -> VersionInformation:
        """The version information of the application one revision above (next_revision())."""
        return application_version_information(self.major, self.minor, self.revision + 1)


def module_directory(build_directory: Path, module: str) -> Path:
    """The directory of a Zephyr module used by the build (zephyr_modules.txt)."""
    modules = build_directory / "zephyr_modules.txt"
    try:
        for line in modules.read_text(encoding="utf-8").splitlines():
            fields = line.split('"')
            if len(fields) > 3 and fields[1] == module:
                return Path(fields[3])
    except OSError as error:
        raise BootImageError(f"cannot read {modules}: {error}") from error
    raise BootImageError(f"no {module} module in {modules}: not an nRF Connect SDK build")


def bootloader_scripts(build_directory: Path) -> Path:
    """The bootloader scripts of the nRF Connect SDK used by the build."""
    return module_directory(build_directory, "nrf") / "scripts" / "bootloader"


def imgtool(build_directory: Path) -> Path:
    """The MCUboot image tool of the MCUboot module used by the build."""
    return module_directory(build_directory, "mcuboot") / "scripts" / "imgtool.py"


def read_partition(devicetree, label: str) -> Partition:
    """The partition with the label, at its address in the flash."""
    node = devicetree.label2node.get(label)
    if node is None:
        raise BootImageError(f"no {label} in the devicetree")
    region = node_region(node)
    # Partition addresses are offsets in the flash device: partition -> partitions -> flash.
    flash_address = node.parent.parent.regs[0].addr
    return Partition(label, flash_address + region.address, region.size)


def load_image_devicetree(image_directory: Path):
    """The devicetree of an image of the build, or BootImageError."""
    try:
        return load_devicetree(image_directory)
    except FootprintError as error:
        raise BootImageError(str(error)) from error


def read_configuration_of(image_directory: Path) -> dict[str, str]:
    """The CONFIG_ options of an image of the build, or BootImageError."""
    try:
        return read_configuration(image_directory)
    except FootprintError as error:
        raise BootImageError(str(error)) from error


def read_slots(build_directory: Path) -> tuple[Slot, Slot]:
    """Slots S0 and S1 from the devicetree of b0, with the MCUboot images built for them."""
    devicetree = load_image_devicetree(build_directory / "b0")
    slots = []
    for name, image in (("s0", "mcuboot"), ("s1", "mcuboot_s1_variant")):
        partition = read_partition(devicetree, f"{name}_partition")
        slots.append(
            Slot(
                name=name,
                address=partition.address,
                size=partition.size,
                unsigned_hex=build_directory / image / "zephyr" / "zephyr.hex",
                signed_hex=build_directory / f"signed_by_b0_{image}.hex",
            )
        )
    return slots[0], slots[1]


def read_application_slots(build_directory: Path) -> tuple[Partition, Partition]:
    """The primary and secondary application slots, from the devicetree of the application."""
    devicetree = load_image_devicetree(build_directory / "app")
    return read_partition(devicetree, "slot0_partition"), read_partition(
        devicetree, "slot1_partition"
    )


def read_hex(path: Path) -> IntelHex:
    """An Intel HEX file, or BootImageError."""
    if not path.is_file():
        raise BootImageError(f"{path} not found")
    return IntelHex(str(path))


def read_binary(path: Path) -> bytes:
    """The content of a binary file, or BootImageError."""
    try:
        return path.read_bytes()
    except OSError as error:
        raise BootImageError(f"cannot read {path}: {error}") from error


def header_size(build_directory: Path) -> int:
    """Bytes at the start of the MCUboot image that the b0 signature does not cover."""
    configuration = read_configuration_of(build_directory / "mcuboot")
    return int(configuration.get("CONFIG_ROM_START_OFFSET", "0"), 0)


def mcuboot_signing_key(build_directory: Path) -> Path:
    """The private key that the build signs the application with for MCUboot, from the application
    build. MCUboot builds in the public keys only (CONFIG_BOOT_SIGNATURE_KEY_FILE of MCUboot)."""
    configuration = read_configuration_of(build_directory / "app")
    key = configuration.get("CONFIG_MCUBOOT_SIGNATURE_KEY_FILE")
    if not key:
        raise BootImageError("no CONFIG_MCUBOOT_SIGNATURE_KEY_FILE in the application build")
    return Path(key)


def read_image_header(image: bytes) -> ImageHeader:
    """The header at the start of an image signed for MCUboot."""
    if len(image) < struct.calcsize(IMAGE_HEADER_FORMAT):
        raise BootImageError("image too short for an MCUboot header")
    fields = struct.unpack_from(IMAGE_HEADER_FORMAT, image)
    magic, _, size_of_header, _, image_size, _, major, minor, revision, build_number = fields
    if magic != IMAGE_MAGIC:
        raise BootImageError("no MCUboot header at the start of the image")
    return ImageHeader(size_of_header, image_size, major, minor, revision, build_number)


def magic_value(signed_image: IntelHex) -> str:
    """Magic words of the validation data of the image, in the format of validation_data.py."""
    data = signed_image.tobinstr(start=signed_image.maxaddr() + 1 - VALIDATION_DATA_SIZE)
    words = struct.unpack_from(f"<{MAGIC_WORD_COUNT}I", data)
    if words[0] != FW_INFO_MAGIC_COMMON:
        raise BootImageError("no b0 validation data at the end of the signed MCUboot image")
    return ",".join(hex(word) for word in words)


def write_slot_image(image: IntelHex, slot: Partition, path: Path) -> None:
    """Writes the image as the whole content of the slot: the rest of the slot erased."""
    if len(image) and (
        image.minaddr() < slot.address or image.maxaddr() >= slot.address + slot.size
    ):
        raise BootImageError(f"{path.name} does not fit in slot {slot.name}")
    content = IntelHex()
    content.puts(slot.address, bytes([ERASED_BYTE]) * slot.size)
    content.merge(image, overlap="replace")
    content.write_hex_file(str(path))


def inverted_byte(image: IntelHex, start: int, end: int) -> IntelHex:
    """A copy of the image with the byte halfway between the two addresses inverted."""
    result = IntelHex()
    result.merge(image)
    address = start + (end - start) // 2
    result[address] = result[address] ^ 0xFF
    return result


def tampered(signed_image: IntelHex, skip: int) -> IntelHex:
    """The image signed for b0 with one byte of its code inverted, halfway through it."""
    code_start = signed_image.minaddr() + skip
    code_end = signed_image.maxaddr() + 1 - VALIDATION_DATA_SIZE
    return inverted_byte(signed_image, code_start, code_end)


def firmware_version(image: IntelHex, fw_info_address: int) -> int:
    """The firmware version of the fw_info structure at the address, which b0 compares."""
    if image[fw_info_address : fw_info_address + 4].tobinstr() != struct.pack(
        "<I", FW_INFO_MAGIC_COMMON
    ):
        raise BootImageError(f"no fw_info structure at 0x{fw_info_address:x}")
    version_address = fw_info_address + FW_INFO_VERSION_OFFSET
    return struct.unpack("<I", image[version_address : version_address + 4].tobinstr())[0]


def with_firmware_version(image: IntelHex, fw_info_address: int, version: int) -> IntelHex:
    """A copy of the image with another firmware version in its fw_info structure."""
    firmware_version(image, fw_info_address)
    result = IntelHex()
    result.merge(image)
    result.puts(fw_info_address + FW_INFO_VERSION_OFFSET, struct.pack("<I", version))
    return result


def version_information_fields(image: IntelHex, address: int) -> tuple[int, ...]:
    """The first fields of the version information at the address (VERSION_INFO_HEAD_FORMAT)."""
    size = struct.calcsize(VERSION_INFO_HEAD_FORMAT)
    fields = struct.unpack(VERSION_INFO_HEAD_FORMAT, image.tobinstr(start=address, size=size))
    if fields[0] != VERSION_INFO_MAGIC:
        raise BootImageError(f"no version information at 0x{address:x}")
    return fields


def version_information(image: IntelHex, address: int) -> VersionInformation:
    """The version information of the image at the address."""
    _, _, _, version, subversion, revision, _, counter = version_information_fields(image, address)
    return VersionInformation(version, subversion, revision, counter)


def with_version_information(
    image: IntelHex, address: int, information: VersionInformation
) -> IntelHex:
    """A copy of the image whose version information at the address carries another version and
    counter, its other fields unchanged."""
    magic, layout, kind, _, _, _, flags, _ = version_information_fields(image, address)
    head = struct.pack(
        VERSION_INFO_HEAD_FORMAT,
        magic,
        layout,
        kind,
        information.version,
        information.subversion,
        information.revision,
        flags,
        information.counter,
    )
    result = IntelHex()
    result.merge(image)
    result.puts(address, head)
    return result


def relocated(image: bytes, address: int) -> IntelHex:
    """A binary image placed at the address."""
    result = IntelHex()
    result.puts(address, image)
    return result


def run_tool(tool: Path, *arguments: str | Path) -> bytes:
    """Runs a Python signing tool of the SDK, returns its standard output."""
    command = [sys.executable, str(tool), *map(str, arguments)]
    completed = subprocess.run(command, capture_output=True, check=False)
    if completed.returncode != 0:
        raise BootImageError(f"{tool.name} failed: {completed.stderr.decode(errors='replace')}")
    return completed.stdout


def signed(
    scripts: Path, unsigned_hex: Path, private_key: Path, skip: int, magic: str, work: Path
) -> IntelHex:
    """The unsigned MCUboot image signed for b0 with the key: hash, signature, validation data."""
    digest = work / f"{private_key.stem}.sha256"
    signature = work / f"{private_key.stem}.signature"
    public_key = work / f"{private_key.stem}_public.pem"
    output = work / f"{private_key.stem}_signed.hex"
    digest.write_bytes(run_tool(scripts / "hash.py", "--in", unsigned_hex, "--skip", hex(skip)))
    run_tool(
        scripts / "do_sign.py",
        "--private-key",
        private_key,
        "--in",
        digest,
        "--out",
        signature,
    )
    run_tool(scripts / "keygen.py", "--public", "--in", private_key, "--out", public_key)
    run_tool(
        scripts / "validation_data.py",
        "--input",
        unsigned_hex,
        "--skip",
        hex(skip),
        "--output-hex",
        output,
        "--offset",
        "0",
        "--signature",
        signature,
        "--public-key",
        public_key,
        "--magic-value",
        magic,
    )
    return read_hex(output)


@dataclass
class MCUbootSignature:
    """How imgtool signs an image for MCUboot, as the build does."""

    tool: Path
    key: Path
    version: str
    header_size: int
    slot_size: int
    # Address the image is linked for: the primary slot of the application, or S0/S1 for MCUboot
    load_address: int
    # Whether the image carries a security counter: the application does, MCUboot does not (b0
    # checks its version)
    security_counter: bool = True


def sign_arguments(
    signature: MCUbootSignature, pending: bool, permanent: bool = False
) -> list[str | Path]:
    """The arguments of imgtool sign, without the input and output files. A pending image is padded
    to the slot size and marked for installation at the next boot: on trial (test), or permanent
    (confirmed), as an update uploaded to the secondary slot."""
    arguments: list[str | Path] = [
        "sign",
        "--version",
        signature.version,
        "--align",
        str(IMAGE_ALIGNMENT),
        "--header-size",
        hex(signature.header_size),
        "--slot-size",
        hex(signature.slot_size),
        "--rom-fixed",
        hex(signature.load_address),
        "-k",
        signature.key,
    ]
    if signature.security_counter:
        arguments += ["--security-counter", SECURITY_COUNTER_FROM_VERSION]
    if pending:
        arguments.append("--pad")
        if permanent:
            arguments.append("--confirm")
    return arguments


def mcuboot_signed(
    signature: MCUbootSignature,
    unsigned_binary: Path,
    output: Path,
    pending: bool,
    permanent: bool = False,
) -> bytes:
    """The binary image signed for MCUboot (sign_arguments())."""
    run_tool(
        signature.tool, *sign_arguments(signature, pending, permanent), unsigned_binary, output
    )
    return read_binary(output)


def write_mcuboot_images(
    build_directory: Path, unknown_key: Path, work: Path, write: ImageWriter
) -> None:
    """The MCUboot images of slots S0 and S1 that b0 verifies."""
    scripts = bootloader_scripts(build_directory)
    s0, s1 = read_slots(build_directory)
    skip = header_size(build_directory)
    s0_signed = read_hex(s0.signed_hex)
    s1_signed = read_hex(s1.signed_hex)
    magic = magic_value(s0_signed)
    write(tampered(s0_signed, skip), s0, "mcuboot_s0_tampered.hex")
    write(tampered(s1_signed, skip), s1, "mcuboot_s1_tampered.hex")
    write(read_hex(s0.unsigned_hex), s0, "mcuboot_s0_unsigned.hex")
    write(
        signed(scripts, s0.unsigned_hex, unknown_key, skip, magic, work),
        s0,
        "mcuboot_s0_wrong_key.hex",
    )
    write(
        signed(scripts, s0.unsigned_hex, B0_RESERVE_KEY, skip, magic, work),
        s0,
        "mcuboot_s0_reserve_key_1.hex",
    )
    write(IntelHex(), s1, "s1_erased.hex")


def application_signature(build_directory: Path) -> tuple[MCUbootSignature, ImageHeader]:
    """How the build signs the application for the primary slot, and the header it wrote."""
    application = build_directory / "app" / "zephyr"
    primary, _ = read_application_slots(build_directory)
    header = read_image_header(read_binary(application / "zephyr.signed.bin"))
    signature = MCUbootSignature(
        tool=imgtool(build_directory),
        key=mcuboot_signing_key(build_directory),
        version=header.version(),
        header_size=header.header_size,
        slot_size=primary.size,
        load_address=primary.address,
    )
    return signature, header


def largest_application_size(build_directory: Path, primary: Partition) -> int:
    """The size of the largest application image, MCUboot header included: the primary slot
    without the space that the build reserves at its end for the swap and the trailer
    (CONFIG_ROM_END_OFFSET of the application), as report_footprint.py counts it."""
    configuration = read_configuration_of(build_directory / "app")
    return primary.size - int(configuration.get("CONFIG_ROM_END_OFFSET", "0"), 0)


def padded(binary: bytes, size: int) -> bytes:
    """The binary image followed by erased bytes up to the size."""
    if len(binary) > size:
        raise BootImageError(f"image of {len(binary)} bytes, larger than {size} bytes")
    return binary + bytes([ERASED_BYTE]) * (size - len(binary))


def newer_application(build_directory: Path, work: Path) -> Path:
    """The unsigned application of the build with the version information of the application one
    revision above: its version and security counter. Returns the path of its binary file."""
    signature, header = application_signature(build_directory)
    binary = build_directory / "app" / "zephyr" / "zephyr.bin"
    image = relocated(read_binary(binary), signature.load_address)
    address = signature.load_address + header.header_size + VERSION_INFO_OFFSET
    newer = with_version_information(image, address, header.next_revision_information())
    path = work / "application_newer_unsigned.bin"
    newer.tobinfile(str(path), start=signature.load_address)
    return path


def write_application_images(
    build_directory: Path, unknown_key: Path, newer_binary: Path, work: Path, write: ImageWriter
) -> None:
    """The application images that MCUboot verifies, in the primary slot, and the updates. The
    images one revision above are signed from newer_binary (newer_application())."""
    application = build_directory / "app" / "zephyr"
    unsigned_binary = application / "zephyr.bin"
    primary, secondary = read_application_slots(build_directory)
    signed_application = read_hex(application / "zephyr.signed.hex")
    signature, header = application_signature(build_directory)
    unknown_signature = replace(signature, key=unknown_key)

    code_start = primary.address + header.header_size
    write(
        inverted_byte(signed_application, code_start, code_start + header.image_size),
        primary,
        "application_tampered.hex",
    )
    write(read_hex(application / "zephyr.hex"), primary, "application_unsigned.hex")
    write(signed_application, primary, "application_older.hex")
    # MCUboot counts the TLVs that imgtool appends (hash, key, signature, security counter) in the
    # image size: those of the build, give or take a byte of the signature
    tlv_area_size = len(read_binary(application / "zephyr.signed.bin")) - len(
        read_binary(unsigned_binary)
    )
    full_size_binary = work / "application_full_size_unsigned.bin"
    full_size_binary.write_bytes(
        padded(
            read_binary(unsigned_binary),
            largest_application_size(build_directory, primary) - tlv_area_size,
        )
    )
    newer_signature = replace(signature, version=header.next_revision())
    for primary_signature, binary, name in (
        (unknown_signature, unsigned_binary, "application_wrong_key"),
        (newer_signature, newer_binary, "application_newer"),
        (
            replace(signature, security_counter=False),
            unsigned_binary,
            "application_without_security_counter",
        ),
        (
            replace(signature, key=MCUBOOT_RESERVE_KEYS[0]),
            unsigned_binary,
            "application_reserve_key_1",
        ),
        (
            replace(signature, key=MCUBOOT_RESERVE_KEYS[1]),
            unsigned_binary,
            "application_reserve_key_2",
        ),
        (signature, full_size_binary, "application_full_size"),
    ):
        image = mcuboot_signed(primary_signature, binary, work / f"{name}.bin", pending=False)
        write(relocated(image, primary.address), primary, f"{name}.hex")

    update_signature = replace(newer_signature, slot_size=secondary.size)
    for secondary_signature, binary, permanent, name in (
        (update_signature, newer_binary, False, "application_update"),
        (
            replace(update_signature, key=unknown_key),
            newer_binary,
            False,
            "application_update_wrong_key",
        ),
        (update_signature, newer_binary, True, "application_update_permanent"),
        (
            replace(signature, slot_size=secondary.size),
            unsigned_binary,
            False,
            "application_downgrade",
        ),
        (
            replace(update_signature, key=MCUBOOT_RESERVE_KEYS[0]),
            newer_binary,
            False,
            "application_update_reserve_key_1",
        ),
    ):
        update = mcuboot_signed(
            secondary_signature,
            binary,
            work / f"{name}.bin",
            pending=True,
            permanent=permanent,
        )
        write(relocated(update, secondary.address), secondary, f"{name}.hex")


def write_recovery_uploads(
    build_directory: Path, unknown_key: Path, newer_binary: Path, output_directory: Path
) -> list[Path]:
    """The application images that a host uploads in recovery mode, returns their paths. Serial
    recovery writes them into the primary slot as they are: binary files, not padded. The images
    one revision above are signed from newer_binary (newer_application())."""
    unsigned_binary = build_directory / "app" / "zephyr" / "zephyr.bin"
    signature, header = application_signature(build_directory)
    upload_signature = replace(signature, version=header.next_revision())
    paths = []
    for upload, binary, name in (
        (upload_signature, newer_binary, "application_recovery.bin"),
        (
            replace(upload_signature, key=unknown_key),
            newer_binary,
            "application_recovery_wrong_key.bin",
        ),
        (signature, unsigned_binary, "application_recovery_older.bin"),
        (
            replace(upload_signature, key=MCUBOOT_RESERVE_KEYS[0]),
            newer_binary,
            "application_recovery_reserve_key_1.bin",
        ),
    ):
        path = output_directory / name
        mcuboot_signed(upload, binary, path, pending=False)
        paths.append(path)
    return paths


def mcuboot_fw_info_address(build_directory: Path, slot: Partition) -> int:
    """The address of the fw_info structure of the MCUboot of the slot, which b0 reads."""
    configuration = read_configuration_of(build_directory / "mcuboot")
    fw_info_offset = int(configuration.get("CONFIG_FW_INFO_OFFSET", "0"), 0)
    return slot.address + header_size(build_directory) + fw_info_offset


def mcuboot_firmware_version(build_directory: Path) -> int:
    """The firmware version of the MCUboot of the build, the same in S0 and S1."""
    _, s1 = read_slots(build_directory)
    return firmware_version(read_hex(s1.unsigned_hex), mcuboot_fw_info_address(build_directory, s1))


def write_mcuboot_update(
    build_directory: Path, update_version: int, work: Path, write: ImageWriter
) -> None:
    """An update of MCUboot for slot S1, in the secondary application slot, with the firmware
    version given: in its fw_info structure, and as the counter of its version information."""
    scripts = bootloader_scripts(build_directory)
    _, s1 = read_slots(build_directory)
    _, secondary = read_application_slots(build_directory)
    skip = header_size(build_directory)
    fw_info_address = mcuboot_fw_info_address(build_directory, s1)
    information_address = s1.address + skip + VERSION_INFO_OFFSET
    unsigned = read_hex(s1.unsigned_hex)
    newer = with_firmware_version(unsigned, fw_info_address, update_version)
    newer = with_version_information(
        newer,
        information_address,
        replace(version_information(newer, information_address), counter=update_version),
    )
    newer_hex = work / "mcuboot_update_unsigned.hex"
    newer.write_hex_file(str(newer_hex))
    signed_for_b0 = signed(
        scripts, newer_hex, B0_SIGNING_KEY, skip, magic_value(read_hex(s1.signed_hex)), work
    )
    signed_for_b0_binary = work / "mcuboot_update_signed_for_b0.bin"
    signed_for_b0.tobinfile(str(signed_for_b0_binary), start=s1.address)
    # The outer header of the package of the build gives the MCUboot version
    package = build_directory / "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin"
    signature = MCUbootSignature(
        tool=imgtool(build_directory),
        key=mcuboot_signing_key(build_directory),
        version=read_image_header(read_binary(package)).version(),
        header_size=skip,
        slot_size=secondary.size,
        load_address=s1.address,
        security_counter=False,
    )
    update = mcuboot_signed(
        signature, signed_for_b0_binary, work / "mcuboot_update.bin", pending=True
    )
    write(relocated(update, secondary.address), secondary, "mcuboot_update.hex")


def image_versions(
    header: ImageHeader, mcuboot_version: int, mcuboot_update_version: int
) -> dict[str, str | int]:
    """The versions of the images, by the name of their variable in VERSIONS_FILE."""
    build = header.version_information()
    newer = header.next_revision_information()
    return {
        "BUILD_VERSION": build.text(),
        "BUILD_SECURITY_COUNTER": build.counter,
        "NEWER_VERSION": newer.text(),
        "NEWER_SECURITY_COUNTER": newer.counter,
        "MCUBOOT_FIRMWARE_VERSION": mcuboot_version,
        "MCUBOOT_UPDATE_FIRMWARE_VERSION": mcuboot_update_version,
    }


def write_versions(path: Path, versions: dict[str, str | int]) -> None:
    """Writes the versions of the images as a Robot Framework variable file (Python)."""
    lines = [
        "# Versions of the boot test images, written by scripts/make_boot_test_images.py: a Robot",
        "# Framework variable file.",
        *(f"{name} = {value!r}" for name, value in versions.items()),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_images(build_directory: Path, output_directory: Path) -> list[Path]:
    """Writes every test image and the file of their versions, returns their paths."""
    output_directory.mkdir(parents=True, exist_ok=True)
    images = []

    def write(image: IntelHex, partition: Partition, name: str) -> None:
        path = output_directory / name
        write_slot_image(image, partition, path)
        images.append(path)

    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        # A key that neither b0 nor MCUboot knows
        unknown_key = work / "unknown_private.pem"
        keygen = bootloader_scripts(build_directory) / "keygen.py"
        run_tool(keygen, "--private", "--out", unknown_key)
        newer_binary = newer_application(build_directory, work)
        mcuboot_version = mcuboot_firmware_version(build_directory)
        mcuboot_update_version = mcuboot_version + 1
        write_mcuboot_images(build_directory, unknown_key, work, write)
        write_application_images(build_directory, unknown_key, newer_binary, work, write)
        write_mcuboot_update(build_directory, mcuboot_update_version, work, write)
        images.extend(
            write_recovery_uploads(build_directory, unknown_key, newer_binary, output_directory)
        )

    _, header = application_signature(build_directory)
    versions = output_directory / VERSIONS_FILE
    write_versions(versions, image_versions(header, mcuboot_version, mcuboot_update_version))
    images.append(versions)
    return images


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("build_directory", type=Path, help="tessera/nrf52840 sysbuild build")
    parser.add_argument("--output-dir", type=Path, help="default: <build>/boot-test-images")
    options = parser.parse_args(arguments)
    output_directory = options.output_dir or options.build_directory / "boot-test-images"
    try:
        images = make_images(options.build_directory, output_directory)
    except BootImageError as error:
        print(f"make_boot_test_images: {error}", file=sys.stderr)
        return 1
    for path in images:
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
