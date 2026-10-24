#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Make the MCUboot images that the boot-chain tests program over the merged image of a build.

Input: a tessera/nrf52840 sysbuild build directory (b0 and MCUboot in slots S0 and S1). The
images are signed for b0 with the signing tools of the nRF Connect SDK, as the build does.
Every image covers its whole slot, the space after the MCUboot image erased (0xFF): the
validation data of the image programmed before cannot stay behind it.

Images, in the output directory (default: <build>/boot-test-images):

  mcuboot_s0_tampered.hex      signed MCUboot of S0 with one byte of its code inverted
  mcuboot_s1_tampered.hex      signed MCUboot of S1 with one byte of its code inverted
  mcuboot_s0_unsigned.hex      MCUboot of S0 without validation data
  mcuboot_s0_wrong_key.hex     MCUboot of S0 signed with a new key, not provisioned
  mcuboot_s0_reserve_key_1.hex MCUboot of S0 signed with the first reserve key (keys/dev/)
  s1_erased.hex                slot S1 erased

Runs with the Python of the nRF Connect SDK toolchain (intelhex, cryptography), in the
development container.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

from intelhex import IntelHex
from report_footprint import FootprintError, load_devicetree, node_region, read_configuration

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
RESERVE_KEY = REPOSITORY_ROOT / "keys" / "dev" / "b0_reserve_1_private.pem"

# Validation data appended to an image signed for b0 (ECDSA P-256): magic words (3 x 4 bytes),
# firmware address (4), firmware hash (32), public key (64), signature (64).
VALIDATION_DATA_SIZE = 176
MAGIC_WORD_COUNT = 3
FW_INFO_MAGIC_COMMON = 0x281EE6DE
ERASED_BYTE = 0xFF


class BootImageError(Exception):
    """An input of the build is missing or not as expected."""


@dataclass
class Slot:
    """An MCUboot slot of b0: its partition and the MCUboot images built for it."""

    name: str
    address: int
    size: int
    unsigned_hex: Path
    signed_hex: Path


def bootloader_scripts(build_directory: Path) -> Path:
    """The bootloader scripts of the nRF Connect SDK used by the build (zephyr_modules.txt)."""
    modules = build_directory / "zephyr_modules.txt"
    try:
        for line in modules.read_text(encoding="utf-8").splitlines():
            fields = line.split('"')
            if len(fields) > 3 and fields[1] == "nrf":
                return Path(fields[3]) / "scripts" / "bootloader"
    except OSError as error:
        raise BootImageError(f"cannot read {modules}: {error}") from error
    raise BootImageError(f"no nrf module in {modules}: not an nRF Connect SDK build")


def read_slots(build_directory: Path) -> tuple[Slot, Slot]:
    """Slots S0 and S1 from the devicetree of b0, with the MCUboot images built for them."""
    try:
        devicetree = load_devicetree(build_directory / "b0")
    except FootprintError as error:
        raise BootImageError(str(error)) from error
    slots = []
    for name, image in (("s0", "mcuboot"), ("s1", "mcuboot_s1_variant")):
        node = devicetree.label2node.get(f"{name}_partition")
        if node is None:
            raise BootImageError(f"no {name}_partition in the devicetree of b0")
        region = node_region(node)
        # Partition addresses are offsets in the flash device: partition -> partitions -> flash.
        flash_address = node.parent.parent.regs[0].addr
        slots.append(
            Slot(
                name=name,
                address=flash_address + region.address,
                size=region.size,
                unsigned_hex=build_directory / image / "zephyr" / "zephyr.hex",
                signed_hex=build_directory / f"signed_by_b0_{image}.hex",
            )
        )
    return slots[0], slots[1]


def read_hex(path: Path) -> IntelHex:
    """An Intel HEX file, or BootImageError."""
    if not path.is_file():
        raise BootImageError(f"{path} not found")
    return IntelHex(str(path))


def header_size(build_directory: Path) -> int:
    """Bytes at the start of the MCUboot image that the b0 signature does not cover."""
    try:
        configuration = read_configuration(build_directory / "mcuboot")
    except FootprintError as error:
        raise BootImageError(str(error)) from error
    return int(configuration.get("CONFIG_ROM_START_OFFSET", "0"), 0)


def magic_value(signed_image: IntelHex) -> str:
    """Magic words of the validation data of the image, in the format of validation_data.py."""
    data = signed_image.tobinstr(start=signed_image.maxaddr() + 1 - VALIDATION_DATA_SIZE)
    words = struct.unpack_from(f"<{MAGIC_WORD_COUNT}I", data)
    if words[0] != FW_INFO_MAGIC_COMMON:
        raise BootImageError("no b0 validation data at the end of the signed MCUboot image")
    return ",".join(hex(word) for word in words)


def write_slot_image(image: IntelHex, slot: Slot, path: Path) -> None:
    """Writes the image as the whole content of the slot: the rest of the slot erased."""
    if len(image) and (
        image.minaddr() < slot.address or image.maxaddr() >= slot.address + slot.size
    ):
        raise BootImageError(f"{path.name} does not fit in slot {slot.name}")
    content = IntelHex()
    content.puts(slot.address, bytes([ERASED_BYTE]) * slot.size)
    content.merge(image, overlap="replace")
    content.write_hex_file(str(path))


def tampered(signed_image: IntelHex, skip: int) -> IntelHex:
    """The signed image with one byte of its code inverted, halfway through the signed data."""
    result = IntelHex()
    result.merge(signed_image)
    code_start = result.minaddr() + skip
    code_end = result.maxaddr() + 1 - VALIDATION_DATA_SIZE
    address = code_start + (code_end - code_start) // 2
    result[address] = result[address] ^ 0xFF
    return result


def run_tool(scripts: Path, tool: str, *arguments: str | Path) -> bytes:
    """Runs a bootloader script of the nRF Connect SDK, returns its standard output."""
    command = [sys.executable, str(scripts / tool), *map(str, arguments)]
    completed = subprocess.run(command, capture_output=True, check=False)
    if completed.returncode != 0:
        raise BootImageError(f"{tool} failed: {completed.stderr.decode(errors='replace')}")
    return completed.stdout


def signed(
    scripts: Path, unsigned_hex: Path, private_key: Path, skip: int, magic: str, work: Path
) -> IntelHex:
    """The unsigned MCUboot image signed for b0 with the key: hash, signature, validation data."""
    digest = work / f"{private_key.stem}.sha256"
    signature = work / f"{private_key.stem}.signature"
    public_key = work / f"{private_key.stem}_public.pem"
    output = work / f"{private_key.stem}_signed.hex"
    digest.write_bytes(run_tool(scripts, "hash.py", "--in", unsigned_hex, "--skip", hex(skip)))
    run_tool(
        scripts, "do_sign.py", "--private-key", private_key, "--in", digest, "--out", signature
    )
    run_tool(scripts, "keygen.py", "--public", "--in", private_key, "--out", public_key)
    run_tool(
        scripts,
        "validation_data.py",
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


def make_images(build_directory: Path, output_directory: Path) -> list[Path]:
    """Writes every test image, returns their paths."""
    scripts = bootloader_scripts(build_directory)
    s0, s1 = read_slots(build_directory)
    skip = header_size(build_directory)
    s0_signed = read_hex(s0.signed_hex)
    s1_signed = read_hex(s1.signed_hex)
    magic = magic_value(s0_signed)
    output_directory.mkdir(parents=True, exist_ok=True)
    images = []

    def write(image: IntelHex, slot: Slot, name: str) -> None:
        path = output_directory / name
        write_slot_image(image, slot, path)
        images.append(path)

    write(tampered(s0_signed, skip), s0, "mcuboot_s0_tampered.hex")
    write(tampered(s1_signed, skip), s1, "mcuboot_s1_tampered.hex")
    write(read_hex(s0.unsigned_hex), s0, "mcuboot_s0_unsigned.hex")
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        new_key = work / "unprovisioned_private.pem"
        run_tool(scripts, "keygen.py", "--private", "--out", new_key)
        write(
            signed(scripts, s0.unsigned_hex, new_key, skip, magic, work),
            s0,
            "mcuboot_s0_wrong_key.hex",
        )
        write(
            signed(scripts, s0.unsigned_hex, RESERVE_KEY, skip, magic, work),
            s0,
            "mcuboot_s0_reserve_key_1.hex",
        )
    write(IntelHex(), s1, "s1_erased.hex")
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
