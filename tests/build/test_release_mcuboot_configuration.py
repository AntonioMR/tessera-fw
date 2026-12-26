# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release MCUboot images (slots S0 and S1).

The release fragment of MCUboot (app/sysbuild/mcuboot_release.conf) reaches MCUboot only through
the build type suffix, like the one of b0, and repeats the recovery mode of mcuboot.conf. The other
checks pin the boot chain choices of the board (boards/tessera/Kconfig.sysbuild), whose defaults an
SDK update could change without any error.
"""

import struct

import pytest

# Size of a function pointer in the serial functions of MCUboot (struct boot_uart_funcs)
POINTER_SIZE = 4
# Bit 0 of a function address on the Arm Thumb instruction set
THUMB_BIT = 1
# Power of the USB device in recovery mode, in units of 2 mA: 100 mA
RECOVERY_USB_MAX_POWER = "50"
# Seconds without activity after which recovery mode ends: 5 minutes
RECOVERY_IDLE_TIMEOUT_SECONDS = "300"
# Keys that MCUboot verifies the images with: the signing key and two reserve keys
MCUBOOT_VERIFICATION_KEY_COUNT = 3


def read_symbol_addresses(elf_path, names):
    """Addresses of the named symbols of an ELF file, without the Thumb bit of functions."""
    elffile = pytest.importorskip("elftools.elf.elffile")
    with elf_path.open("rb") as elf_file:
        symbols = elffile.ELFFile(elf_file).get_section_by_name(".symtab").iter_symbols()
        return {
            symbol.name: symbol["st_value"] & ~THUMB_BIT
            for symbol in symbols
            if symbol.name in names
        }


def read_first_pointer(elf_path, symbol_name):
    """First pointer stored in a data object of an ELF file, without its Thumb bit."""
    elffile = pytest.importorskip("elftools.elf.elffile")
    constants = pytest.importorskip("elftools.elf.constants")
    with elf_path.open("rb") as elf_file:
        elf = elffile.ELFFile(elf_file)
        symbol = elf.get_section_by_name(".symtab").get_symbol_by_name(symbol_name)
        assert symbol, f"no symbol {symbol_name} in {elf_path}"
        address = symbol[0]["st_value"]
        for section in elf.iter_sections():
            start = section["sh_addr"]
            loaded = section["sh_flags"] & constants.SH_FLAGS.SHF_ALLOC
            has_data = section["sh_type"] != "SHT_NOBITS"
            if loaded and has_data and start <= address < start + section["sh_size"]:
                offset = address - start
                data = section.data()[offset : offset + POINTER_SIZE]
                (pointer,) = struct.unpack("<I", data)
                return pointer & ~THUMB_BIT
    pytest.fail(f"{symbol_name} has no initialised data in {elf_path}")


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


@pytest.mark.verifies("MU-03")
def test_mcuboot_waits_for_an_image_without_a_valid_application(mcuboot_configuration):
    assert mcuboot_configuration.get("CONFIG_BOOT_SERIAL_NO_APPLICATION") == "y"
    # Without USB power the recovery hook turns the device off, until USB power wakes it up
    assert mcuboot_configuration.get("CONFIG_POWEROFF") == "y"


@pytest.mark.verifies("FR-11")
@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_BOOT_SERIAL_IMG_GRP_IMAGE_STATE",
        "CONFIG_BOOT_SERIAL_IMG_GRP_SLOT_INFO",
        "CONFIG_BOOT_MGMT_ECHO",
        "CONFIG_ENABLE_MGMT_PERUSER",
        "CONFIG_BOOT_MGMT_CUSTOM_STORAGE_ERASE",
    ],
)
def test_serial_recovery_serves_image_list_upload_and_reset_only(mcuboot_configuration, symbol):
    assert symbol not in mcuboot_configuration, f"{symbol} adds a command to serial recovery"


def test_recovery_mode_has_a_usb_product_id_of_its_own(
    mcuboot_configuration, application_configuration
):
    vendor_id = int(mcuboot_configuration["CONFIG_USB_DEVICE_VID"], 16)
    product_id = int(mcuboot_configuration["CONFIG_USB_DEVICE_PID"], 16)
    assert vendor_id == int(application_configuration["CONFIG_TESSERA_USB_TRANSPORT_VENDOR_ID"], 16)
    assert product_id != int(
        application_configuration["CONFIG_TESSERA_USB_TRANSPORT_PRODUCT_ID"], 16
    )
    assert (
        mcuboot_configuration["CONFIG_USB_DEVICE_MANUFACTURER"]
        == application_configuration["CONFIG_TESSERA_USB_TRANSPORT_MANUFACTURER"]
    )
    assert mcuboot_configuration["CONFIG_USB_DEVICE_PRODUCT"] == '"Tessera Badge Bootloader"'
    # Bus-powered, at 100 mA
    assert "CONFIG_USB_SELF_POWERED" not in mcuboot_configuration
    assert mcuboot_configuration.get("CONFIG_USB_MAX_POWER") == RECOVERY_USB_MAX_POWER


@pytest.mark.verifies("FR-07")
def test_mcuboot_shows_the_bootloader_pattern_on_led_2(mcuboot_configuration):
    # MCUboot turns LED-2 on in recovery mode, and the indication hook shows the bootloader
    # pattern from there and while MCUboot installs or reverts an update
    assert mcuboot_configuration.get("CONFIG_MCUBOOT_INDICATION_LED") == "y"
    assert mcuboot_configuration.get("CONFIG_TESSERA_BOOTLOADER_INDICATION") == "y"


@pytest.mark.verifies("FW-18")
def test_recovery_mode_ends_after_5_minutes_without_activity(mcuboot_configuration):
    assert (
        mcuboot_configuration.get("CONFIG_TESSERA_BOOTLOADER_RECOVERY_IDLE_TIMEOUT_S")
        == RECOVERY_IDLE_TIMEOUT_SECONDS
    )


@pytest.mark.verifies("FW-18")
def test_serial_recovery_reads_the_host_through_the_supervision(mcuboot_elf):
    # The link wraps console_read(): the read function in the serial functions of MCUboot
    # (boot_funcs) must be the wrap, or the idle timeout ends an upload in progress
    addresses = read_symbol_addresses(mcuboot_elf, {"__wrap_console_read"})
    assert "__wrap_console_read" in addresses, "the recovery supervision is not linked"
    assert read_first_pointer(mcuboot_elf, "boot_funcs") == addresses["__wrap_console_read"]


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


@pytest.mark.verifies("SW-03")
def test_mcuboot_builds_in_the_signing_key_and_two_reserve_keys(mcuboot_configuration):
    # The keys of SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES (sysbuild/), which replace the
    # signing key that sysbuild sets: a list needs the multi-key option of MCUboot
    keys = mcuboot_configuration.get("CONFIG_BOOT_SIGNATURE_KEY_FILE", "").strip('"').split(",")
    assert len(keys) == MCUBOOT_VERIFICATION_KEY_COUNT
    assert mcuboot_configuration.get("CONFIG_BOOT_SIGNATURE_KEY_FILE_MULTI") == "y"


def test_mcuboot_verifies_with_the_functions_of_b0(mcuboot_configuration):
    # Same backend as b0 (software), which Renode runs
    assert mcuboot_configuration.get("CONFIG_BOOT_NRF_EXTERNAL_CRYPTO") == "y"


def test_mcuboot_swaps_using_move(mcuboot_configuration):
    # The largest application image (392 KB) is sized for this upgrade mode
    assert mcuboot_configuration.get("CONFIG_BOOT_SWAP_USING_MOVE") == "y"


@pytest.mark.verifies("SW-04")
@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_MCUBOOT_HW_DOWNGRADE_PREVENTION",
        "CONFIG_MCUBOOT_HW_DOWNGRADE_PREVENTION_COUNTER_LIMITED",
        "CONFIG_TESSERA_BOOTLOADER_SECURITY_COUNTER",
        "CONFIG_TESSERA_FLASH_WRITE_PROTECT_NRF",
    ],
)
def test_mcuboot_refuses_an_application_older_than_its_security_counter(
    mcuboot_configuration, symbol
):
    # The sysbuild of the SDK sets the downgrade prevention to n on the nRF52840 with b0: the
    # MCUboot fragments override it, and the counter is stored by lib/bootloader/security_counter
    assert mcuboot_configuration.get(symbol) == "y"


@pytest.mark.verifies("FW-24")
@pytest.mark.parametrize(
    "symbol", ["CONFIG_BOOT_KEYS_REVOCATION", "CONFIG_TESSERA_BOOTLOADER_KEY_REVOCATION"]
)
def test_mcuboot_revokes_the_keys_before_the_key_of_the_application(mcuboot_configuration, symbol):
    # The revocation backend of MCUboot is lib/bootloader/key_revocation, with the patch of
    # bootutil_find_key() that refuses a revoked key (zephyr/patches.yml)
    assert mcuboot_configuration.get(symbol) == "y"


@pytest.mark.verifies("FW-13")
def test_mcuboot_reports_a_revert_to_the_application(mcuboot_configuration):
    # After a revert MCUboot marks the previous image as confirmed: the status hook records the
    # revert in the update report, which the application reads (lib/bootloader/update_report)
    assert mcuboot_configuration.get("CONFIG_TESSERA_BOOTLOADER_UPDATE_REPORT") == "y"
