# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/make_boot_test_images.py (the parts that do not run the SDK signing tools)."""

import struct

import pytest

SLOT_ADDRESS = 0x8000
SLOT_SIZE = 0x1000
HEADER_SIZE = 0x200
CODE_SIZE = 0x400
MAGIC_WORDS = (0x281EE6DE, 0x86518483, 0x13402)


def signed_image(boot_images, magic_words=MAGIC_WORDS):
    """An image signed for b0: header, code, then the validation data with its magic words."""
    from intelhex import IntelHex

    code = bytes(index % 251 for index in range(HEADER_SIZE + CODE_SIZE))
    validation = struct.pack("<3I", *magic_words)
    validation += bytes(boot_images.VALIDATION_DATA_SIZE - len(validation))
    image = IntelHex()
    image.puts(SLOT_ADDRESS, code + validation)
    return image


def slot(boot_images, tmp_path):
    return boot_images.Slot(
        name="s0",
        address=SLOT_ADDRESS,
        size=SLOT_SIZE,
        unsigned_hex=tmp_path / "unsigned.hex",
        signed_hex=tmp_path / "signed.hex",
    )


def test_tampered_image_differs_in_one_byte_of_the_signed_code(boot_images):
    original = signed_image(boot_images)
    tampered = boot_images.tampered(original, HEADER_SIZE)
    differences = [
        address for address in original.addresses() if original[address] != tampered[address]
    ]
    assert len(differences) == 1
    assert SLOT_ADDRESS + HEADER_SIZE <= differences[0] < SLOT_ADDRESS + HEADER_SIZE + CODE_SIZE
    assert tampered[differences[0]] == original[differences[0]] ^ 0xFF


def test_tampering_leaves_the_original_image_unchanged(boot_images):
    original = signed_image(boot_images)
    content = original.tobinstr()
    boot_images.tampered(original, HEADER_SIZE)
    assert original.tobinstr() == content


def test_slot_image_covers_the_whole_slot_with_erased_bytes(boot_images, tmp_path):
    from intelhex import IntelHex

    image = IntelHex()
    image.puts(SLOT_ADDRESS, b"\x01\x02\x03\x04")
    path = tmp_path / "slot.hex"
    boot_images.write_slot_image(image, slot(boot_images, tmp_path), path)
    written = IntelHex(str(path))
    assert (written.minaddr(), written.maxaddr()) == (SLOT_ADDRESS, SLOT_ADDRESS + SLOT_SIZE - 1)
    assert written.tobinstr() == b"\x01\x02\x03\x04" + b"\xff" * (SLOT_SIZE - 4)


def test_empty_image_erases_the_slot(boot_images, tmp_path):
    from intelhex import IntelHex

    path = tmp_path / "erased.hex"
    boot_images.write_slot_image(IntelHex(), slot(boot_images, tmp_path), path)
    assert IntelHex(str(path)).tobinstr() == b"\xff" * SLOT_SIZE


def test_image_outside_its_slot_is_rejected(boot_images, tmp_path):
    from intelhex import IntelHex

    image = IntelHex()
    image.puts(SLOT_ADDRESS + SLOT_SIZE - 2, b"\x00\x00\x00\x00")
    with pytest.raises(boot_images.BootImageError, match="does not fit"):
        boot_images.write_slot_image(image, slot(boot_images, tmp_path), tmp_path / "out.hex")


def test_magic_value_is_read_from_the_validation_data(boot_images):
    assert boot_images.magic_value(signed_image(boot_images)) == "0x281ee6de,0x86518483,0x13402"


def test_image_without_validation_data_is_rejected(boot_images):
    with pytest.raises(boot_images.BootImageError, match="no b0 validation data"):
        boot_images.magic_value(signed_image(boot_images, magic_words=(0, 0, 0)))


def test_bootloader_scripts_are_found_in_the_nrf_module(boot_images, tmp_path):
    (tmp_path / "zephyr_modules.txt").write_text(
        '"zephyr":"/sdk/zephyr":"/sdk/zephyr"\n"nrf":"/sdk/nrf":"/sdk/nrf"\n', encoding="utf-8"
    )
    assert boot_images.bootloader_scripts(tmp_path).as_posix() == "/sdk/nrf/scripts/bootloader"


def test_build_without_the_nrf_module_is_rejected(boot_images, tmp_path):
    (tmp_path / "zephyr_modules.txt").write_text('"zephyr":"/z":"/z"\n', encoding="utf-8")
    with pytest.raises(boot_images.BootImageError, match="no nrf module"):
        boot_images.bootloader_scripts(tmp_path)
