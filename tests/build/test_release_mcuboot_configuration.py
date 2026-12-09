# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release MCUboot images (slots S0 and S1).

The release fragment of MCUboot (app/sysbuild/mcuboot_release.conf) reaches MCUboot only through
the build type suffix, like the one of b0, and repeats the recovery mode of mcuboot.conf. The other
checks pin the boot chain choices of the board (boards/tessera/Kconfig.sysbuild), whose defaults an
SDK update could change without any error.
"""

import pytest


@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_LOG",
        "CONFIG_PRINTK",
        "CONFIG_CONSOLE",
        "CONFIG_UART_CONSOLE",
        "CONFIG_BOOT_BANNER",
        # The serial drivers stay for the CDC ACM interface of recovery mode, without the UART one
        "CONFIG_UART_NRFX",
    ],
)
def test_release_mcuboot_has_no_console_output_or_logging(mcuboot_configuration, symbol):
    assert symbol not in mcuboot_configuration, f"{symbol} is enabled in a release MCUboot image"


@pytest.mark.verifies("SW-13")
def test_mcuboot_serves_serial_recovery_over_usb(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_MCUBOOT_SERIAL") == "y"
    assert mcuboot_configuration.get("CONFIG_BOOT_SERIAL_CDC_ACM") == "y"


@pytest.mark.verifies("FR-09", "SW-10")
def test_mcuboot_enters_recovery_through_the_boot_mode_only(mcuboot_configuration):
    # The button entry of MCUboot does not look at USB power: the recovery hook replaces it
    assert mcuboot_configuration.get("CONFIG_BOOT_SERIAL_BOOT_MODE") == "y"
    assert mcuboot_configuration.get("CONFIG_RETENTION_BOOT_MODE") == "y"
    assert "CONFIG_BOOT_SERIAL_ENTRANCE_GPIO" not in mcuboot_configuration
    assert "CONFIG_BOOT_SERIAL_WAIT_FOR_DFU" not in mcuboot_configuration


@pytest.mark.verifies("FR-09", "SW-10")
def test_mcuboot_honours_recovery_requests_with_usb_power_only(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_MCUBOOT_ACTION_HOOKS") == "y"
    assert mcuboot_configuration.get("CONFIG_TESSERA_BOOTLOADER_RECOVERY") == "y"
    assert mcuboot_configuration.get("CONFIG_TESSERA_VBUS_DETECT_NRF") == "y"


@pytest.mark.verifies("FW-18")
def test_mcuboot_does_not_enter_recovery_on_a_reset_from_the_reset_pin(mcuboot_configuration):
    assert "CONFIG_BOOT_SERIAL_PIN_RESET" not in mcuboot_configuration


def test_mcuboot_lights_led_2_in_recovery(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_MCUBOOT_INDICATION_LED") == "y"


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
