# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release b0 image (NSIB).

The release fragment of b0 (app/sysbuild/b0_release.conf) reaches b0 only through the build
type suffix, so a renamed fragment or a missing suffix would leave the debug configuration in
the release image without any build error.
"""

import pytest

# Slots of the monotonic counter in the provision data: one per MCUboot update, for the life of the
# device (app/sysbuild.conf)
MONOTONIC_COUNTER_SLOTS = "240"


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
def test_release_bootloader_has_no_console_output_or_logging(bootloader_configuration, symbol):
    assert symbol not in bootloader_configuration, f"{symbol} is enabled in the release b0 image"


def test_bootloader_protects_its_flash(bootloader_configuration):
    assert bootloader_configuration.get("CONFIG_FPROTECT") == "y"


def test_bootloader_disables_the_flash_patch(bootloader_configuration):
    assert bootloader_configuration.get("CONFIG_DISABLE_FLASH_PATCH") == "y"


@pytest.mark.parametrize(
    "symbol", ["CONFIG_SB_CRYPTO_OBERON_ECDSA_SECP256R1", "CONFIG_SB_CRYPTO_OBERON_SHA256"]
)
def test_bootloader_verifies_with_the_software_backend(bootloader_configuration, symbol):
    # Renode does not model the CryptoCell: the software backend lets it run the same b0
    assert bootloader_configuration.get(symbol) == "y"


@pytest.mark.verifies("SW-04")
def test_bootloader_refuses_an_mcuboot_older_than_its_monotonic_counter(
    bootloader_configuration, sysbuild_configuration
):
    assert bootloader_configuration.get("CONFIG_SB_MONOTONIC_COUNTER_ROLLBACK_PROTECTION") == "y"
    assert sysbuild_configuration.get("SB_CONFIG_SECURE_BOOT_MONOTONIC_COUNTER") == "y"


@pytest.mark.verifies("SW-04")
def test_bootloader_counter_has_a_slot_for_each_mcuboot_update(sysbuild_configuration):
    # b0 cannot be updated: the number of slots is fixed when the device is provisioned
    slots = sysbuild_configuration.get("SB_CONFIG_SECURE_BOOT_NUM_VER_COUNTER_SLOTS")
    assert slots == MONOTONIC_COUNTER_SLOTS
