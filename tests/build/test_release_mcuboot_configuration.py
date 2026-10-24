# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release MCUboot images (slots S0 and S1).

The release fragment of MCUboot (app/sysbuild/mcuboot_release.conf) reaches MCUboot only through
the build type suffix, like the one of b0. The other checks pin the boot chain choices of the board
(boards/tessera/Kconfig.sysbuild), whose defaults an SDK update could change without any error.
"""

import pytest


@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_LOG",
        "CONFIG_PRINTK",
        "CONFIG_SERIAL",
        "CONFIG_CONSOLE",
        "CONFIG_UART_CONSOLE",
        "CONFIG_BOOT_BANNER",
    ],
)
def test_release_mcuboot_has_no_console_output_or_logging(mcuboot_configuration, symbol):
    assert symbol not in mcuboot_configuration, f"{symbol} is enabled in a release MCUboot image"


def test_mcuboot_disables_the_flash_patch(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_DISABLE_FLASH_PATCH") == "y"


def test_mcuboot_is_hardened_against_fault_injection(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_BOOT_FIH_PROFILE_MEDIUM") == "y"


def test_mcuboot_protects_its_slots(mcuboot_configuration):
    # S0 and S1 are write-protected before the application starts
    assert mcuboot_configuration.get("CONFIG_FPROTECT") == "y"


@pytest.mark.verifies("FR-10", "SW-03")
def test_mcuboot_verifies_the_application_on_every_boot(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_BOOT_VALIDATE_SLOT0") == "y"


@pytest.mark.verifies("SW-03", "REG-06")
def test_mcuboot_verifies_ecdsa_p256_signatures(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256") == "y"


def test_mcuboot_verifies_with_the_functions_of_b0(mcuboot_configuration):
    # Same backend as b0 (software), which Renode runs
    assert mcuboot_configuration.get("CONFIG_BOOT_NRF_EXTERNAL_CRYPTO") == "y"


def test_mcuboot_swaps_using_move(mcuboot_configuration):
    # The largest application image (392 KB) is sized for this upgrade mode
    assert mcuboot_configuration.get("CONFIG_BOOT_SWAP_USING_MOVE") == "y"
