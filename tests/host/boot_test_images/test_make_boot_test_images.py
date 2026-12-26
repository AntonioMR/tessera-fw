# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/make_boot_test_images.py (the parts that do not run the SDK signing tools)."""

import struct
from pathlib import Path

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


def test_imgtool_is_found_in_the_mcuboot_module(boot_images, tmp_path):
    (tmp_path / "zephyr_modules.txt").write_text(
        '"mcuboot":"/sdk/bootloader/mcuboot":"/sdk/mcuboot/zephyr"\n', encoding="utf-8"
    )
    expected = "/sdk/bootloader/mcuboot/scripts/imgtool.py"
    assert boot_images.imgtool(tmp_path).as_posix() == expected


def mcuboot_header(boot_images, magic=0x96F3B83D, version=(1, 2, 3, 4)):
    """An MCUboot image header: header size 0x200, image size 0x1234."""
    return struct.pack(
        boot_images.IMAGE_HEADER_FORMAT, magic, 0x30000, HEADER_SIZE, 0, 0x1234, 0, *version
    )


def test_image_header_gives_the_sizes_and_the_version(boot_images):
    header = boot_images.read_image_header(mcuboot_header(boot_images) + bytes(16))
    assert (header.header_size, header.image_size) == (HEADER_SIZE, 0x1234)
    assert header.version() == "1.2.3+4"


def test_update_version_is_one_revision_above(boot_images):
    header = boot_images.read_image_header(mcuboot_header(boot_images))
    assert header.next_revision() == "1.2.4+4"


def test_image_without_mcuboot_header_is_rejected(boot_images):
    with pytest.raises(boot_images.BootImageError, match="no MCUboot header"):
        boot_images.read_image_header(mcuboot_header(boot_images, magic=0))


def application_signature(boot_images, tmp_path, security_counter=True):
    """How the build signs the application for the primary slot."""
    return boot_images.MCUbootSignature(
        tool=tmp_path / "imgtool.py",
        key=tmp_path / "key.pem",
        version="1.2.3+4",
        header_size=HEADER_SIZE,
        slot_size=0x64000,
        load_address=0x30000,
        security_counter=security_counter,
    )


def option_value(arguments, option):
    """The value that follows an option of a command line."""
    return arguments[arguments.index(option) + 1]


def test_application_carries_a_security_counter_from_its_version(boot_images, tmp_path):
    arguments = boot_images.sign_arguments(
        application_signature(boot_images, tmp_path), pending=False
    )
    assert option_value(arguments, "--security-counter") == "auto"
    assert option_value(arguments, "--version") == "1.2.3+4"


def test_mcuboot_update_carries_no_security_counter(boot_images, tmp_path):
    signature = application_signature(boot_images, tmp_path, security_counter=False)
    assert "--security-counter" not in boot_images.sign_arguments(signature, pending=True)


def test_image_for_the_primary_slot_is_neither_padded_nor_marked(boot_images, tmp_path):
    arguments = boot_images.sign_arguments(
        application_signature(boot_images, tmp_path), pending=False
    )
    assert "--pad" not in arguments
    assert "--confirm" not in arguments


def test_update_on_trial_is_padded_without_confirmation(boot_images, tmp_path):
    arguments = boot_images.sign_arguments(
        application_signature(boot_images, tmp_path), pending=True
    )
    assert "--pad" in arguments
    assert "--confirm" not in arguments


def test_permanent_update_is_padded_and_confirmed(boot_images, tmp_path):
    arguments = boot_images.sign_arguments(
        application_signature(boot_images, tmp_path), pending=True, permanent=True
    )
    assert "--pad" in arguments
    assert "--confirm" in arguments


FW_INFO_ADDRESS = SLOT_ADDRESS + 0x400


def image_with_fw_info(boot_images, version=7):
    """An image with an fw_info structure: magic words, total size, size, version."""
    from intelhex import IntelHex

    image = IntelHex()
    image.puts(SLOT_ADDRESS, bytes(0x400))
    image.puts(FW_INFO_ADDRESS, struct.pack("<6I", *MAGIC_WORDS, 0x8C, 0x1000, version))
    return image


def test_firmware_version_is_read_from_the_fw_info_structure(boot_images):
    image = image_with_fw_info(boot_images, version=7)
    assert boot_images.firmware_version(image, FW_INFO_ADDRESS) == 7


def test_new_firmware_version_changes_only_the_version(boot_images):
    original = image_with_fw_info(boot_images, version=7)
    changed = boot_images.with_firmware_version(original, FW_INFO_ADDRESS, 8)
    assert boot_images.firmware_version(changed, FW_INFO_ADDRESS) == 8
    assert boot_images.firmware_version(original, FW_INFO_ADDRESS) == 7
    differences = [
        address for address in original.addresses() if original[address] != changed[address]
    ]
    version_address = FW_INFO_ADDRESS + boot_images.FW_INFO_VERSION_OFFSET
    assert all(version_address <= address < version_address + 4 for address in differences)


def test_missing_fw_info_structure_is_rejected(boot_images):
    with pytest.raises(boot_images.BootImageError, match="no fw_info"):
        boot_images.firmware_version(image_with_fw_info(boot_images), FW_INFO_ADDRESS + 4)


INFORMATION_ADDRESS = SLOT_ADDRESS + 0x300
# Offsets in the version information: version, subversion and revision, then the counter
INFORMATION_VERSION_FIELDS = range(6, 10)
INFORMATION_COUNTER_FIELD = range(12, 16)
# Security counters of the versions 1.2.3 and 1.2.4: major << 24 + minor << 16 + revision
COUNTER_OF_1_2_3 = 0x01020003
COUNTER_OF_1_2_4 = 0x01020004


def image_with_version_information(boot_images, version=(1, 2, 3), counter=COUNTER_OF_1_2_3):
    """An image with a version information: magic, layout, image, version, flags (release), the
    counter, then the rest of the structure."""
    from intelhex import IntelHex

    head = struct.pack(
        boot_images.VERSION_INFO_HEAD_FORMAT,
        boot_images.VERSION_INFO_MAGIC,
        1,
        0,
        *version,
        0x0002,
        counter,
    )
    image = IntelHex()
    image.puts(SLOT_ADDRESS, bytes(0x400))
    image.puts(INFORMATION_ADDRESS, head + b"rest of the structure")
    return image


def test_version_information_is_read_from_the_image(boot_images):
    information = boot_images.version_information(
        image_with_version_information(boot_images), INFORMATION_ADDRESS
    )
    assert information == boot_images.VersionInformation(1, 2, 3, COUNTER_OF_1_2_3)
    assert information.text() == "1.2.3"


def test_new_version_information_changes_only_the_version_and_the_counter(boot_images):
    original = image_with_version_information(boot_images)
    newer = boot_images.VersionInformation(1, 2, 4, COUNTER_OF_1_2_4)
    changed = boot_images.with_version_information(original, INFORMATION_ADDRESS, newer)
    assert boot_images.version_information(changed, INFORMATION_ADDRESS) == newer
    assert boot_images.version_information(original, INFORMATION_ADDRESS).revision == 3
    changed_offsets = {
        address - INFORMATION_ADDRESS
        for address in original.addresses()
        if original[address] != changed[address]
    }
    assert changed_offsets
    assert changed_offsets <= set(INFORMATION_VERSION_FIELDS) | set(INFORMATION_COUNTER_FIELD)


def test_missing_version_information_is_rejected(boot_images):
    image = image_with_version_information(boot_images)
    with pytest.raises(boot_images.BootImageError, match="no version information"):
        boot_images.version_information(image, INFORMATION_ADDRESS + 4)
    with pytest.raises(boot_images.BootImageError, match="no version information"):
        boot_images.with_version_information(
            image, INFORMATION_ADDRESS + 4, boot_images.VersionInformation(1, 2, 4, 0)
        )


def test_version_information_of_an_application_carries_its_security_counter(boot_images):
    header = boot_images.read_image_header(mcuboot_header(boot_images, version=(1, 2, 3, 4)))
    assert header.version_information() == boot_images.VersionInformation(1, 2, 3, COUNTER_OF_1_2_3)
    assert header.next_revision_information() == boot_images.VersionInformation(
        1, 2, 4, COUNTER_OF_1_2_4
    )


def test_versions_are_written_as_a_robot_framework_variable_file(boot_images, tmp_path):
    import runpy

    header = boot_images.read_image_header(mcuboot_header(boot_images, version=(1, 2, 3, 4)))
    path = tmp_path / boot_images.VERSIONS_FILE
    boot_images.write_versions(path, boot_images.image_versions(header, 1, 2))
    variables = {
        name: value for name, value in runpy.run_path(str(path)).items() if not name.startswith("_")
    }
    assert variables == {
        "BUILD_VERSION": "1.2.3",
        "BUILD_SECURITY_COUNTER": COUNTER_OF_1_2_3,
        "NEWER_VERSION": "1.2.4",
        "NEWER_SECURITY_COUNTER": COUNTER_OF_1_2_4,
        "MCUBOOT_FIRMWARE_VERSION": 1,
        "MCUBOOT_UPDATE_FIRMWARE_VERSION": 2,
    }


def test_inverted_byte_is_halfway_between_the_addresses(boot_images):
    original = signed_image(boot_images)
    start = SLOT_ADDRESS + 0x10
    changed = boot_images.inverted_byte(original, start, start + 0x20)
    assert changed[start + 0x10] == original[start + 0x10] ^ 0xFF
    differences = [
        address for address in original.addresses() if original[address] != changed[address]
    ]
    assert differences == [start + 0x10]


def test_relocated_image_starts_at_the_address(boot_images):
    image = boot_images.relocated(b"\x01\x02\x03", 0x94000)
    assert (image.minaddr(), image.maxaddr()) == (0x94000, 0x94002)
    assert image.tobinstr() == b"\x01\x02\x03"


def public_key_of(path):
    """The public key of a PEM key file, private or public, in DER form."""
    from cryptography.hazmat.primitives import serialization

    data = path.read_bytes()
    if b"PRIVATE KEY" in data:
        key = serialization.load_pem_private_key(data, password=None).public_key()
    else:
        key = serialization.load_pem_public_key(data)
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@pytest.mark.verifies("FW-24")
def test_mcuboot_reserve_keys_follow_the_signing_key_in_the_verification_keys(boot_images):
    # The reserve-key images are signed with the keys at index 1 and 2 of MCUboot
    # (SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES of app/sysbuild.conf)
    root = boot_images.REPOSITORY_ROOT
    configuration = (root / "app" / "sysbuild.conf").read_text(encoding="utf-8")
    setting = "SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES="
    line = next(line for line in configuration.splitlines() if line.startswith(setting))
    value = line[len(setting) :].strip('"').replace("${ZEPHYR_TESSERA_MODULE_DIR}", str(root))
    verification_keys = [public_key_of(Path(path)) for path in value.split(",")]
    reserve_keys = [public_key_of(path) for path in boot_images.MCUBOOT_RESERVE_KEYS]
    assert verification_keys[1:] == reserve_keys


def test_padded_image_ends_with_erased_bytes_up_to_the_size(boot_images):
    assert boot_images.padded(b"\x01\x02", 5) == b"\x01\x02\xff\xff\xff"


def test_image_larger_than_the_padded_size_is_rejected(boot_images):
    with pytest.raises(boot_images.BootImageError, match="larger than 2 bytes"):
        boot_images.padded(b"\x01\x02\x03", 2)


def test_largest_application_leaves_the_end_of_the_primary_slot_to_the_swap(boot_images, tmp_path):
    configuration = tmp_path / "app" / "zephyr" / ".config"
    configuration.parent.mkdir(parents=True)
    configuration.write_text("CONFIG_ROM_START_OFFSET=0x200\nCONFIG_ROM_END_OFFSET=0x2096\n")
    primary = boot_images.Partition("slot0_partition", 0x30000, 0x64000)

    assert boot_images.largest_application_size(tmp_path, primary) == 0x64000 - 0x2096
