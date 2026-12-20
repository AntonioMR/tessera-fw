# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the bootloader slots driver of the release application.

The application finds the fw_info structure of the MCUboot of S0 and S1 with the API of the nRF
Connect SDK (drivers/bootloader_slots): the structure is recognised by magic words built from
options of the SDK, which must be those of MCUboot, and the application carries no structure of its
own.
"""

import pytest

# Options of the fw_info structure that the application and MCUboot must share: the magic words,
# the version of the structure, and the value of a structure that b0 has not invalidated
FW_INFO_SHARED_OPTIONS = (
    "CONFIG_FW_INFO_MAGIC_COMMON",
    "CONFIG_FW_INFO_MAGIC_FIRMWARE_INFO",
    "CONFIG_FW_INFO_MAGIC_COMPATIBILITY_ID",
    "CONFIG_FW_INFO_HARDWARE_ID",
    "CONFIG_FW_INFO_VERSION",
    "CONFIG_FW_INFO_CRYPTO_ID",
    "CONFIG_FW_INFO_VALID_VAL",
    "CONFIG_FW_INFO_OFFSET",
)
# Symbol of the fw_info structure of an image (nrf/subsys/fw_info/fw_info.ld)
FW_INFO_START_SYMBOL = "_fw_info_start"


@pytest.mark.verifies("MU-04")
def test_bootloader_slots_are_s0_and_s1(application_devicetree):
    nodes = application_devicetree.label2node
    slots = nodes["bootloader_slots"].props["slots"].val

    assert [slot.path for slot in slots] == [
        nodes["s0_partition"].path,
        nodes["s1_partition"].path,
    ]


@pytest.mark.verifies("MU-04")
def test_application_reads_the_slots_of_b0(application_configuration):
    assert application_configuration.get("CONFIG_TESSERA_BOOTLOADER_SLOTS_NRF") == "y"
    assert application_configuration.get("CONFIG_FW_INFO_API") == "y"


def test_application_carries_no_fw_info_structure(release_build):
    """Only the API that finds the structures: b0 must never find one in the application."""
    elffile = pytest.importorskip("elftools.elf.elffile")
    with (release_build / "app" / "zephyr" / "zephyr.elf").open("rb") as elf_file:
        symbols = elffile.ELFFile(elf_file).get_section_by_name(".symtab")
        assert not symbols.get_symbol_by_name(FW_INFO_START_SYMBOL)


@pytest.mark.verifies("MU-04")
def test_fw_info_of_the_application_matches_mcuboot(application_configuration, mcuboot_image):
    for option in FW_INFO_SHARED_OPTIONS:
        assert application_configuration.get(option) == mcuboot_image.configuration.get(option), (
            option
        )
