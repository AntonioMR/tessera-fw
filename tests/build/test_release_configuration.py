# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the Kconfig configuration of the release application image.

Zephyr only warns when a Kconfig assignment does not take effect, for example when a dependency
is missing, so the build does not catch it. These checks read the final configuration.
"""

import pytest


@pytest.mark.verifies("FW-19")
def test_hardware_stack_guard_is_enabled(application_configuration):
    assert application_configuration.get("CONFIG_HW_STACK_PROTECTION") == "y"


@pytest.mark.verifies("FW-19")
def test_stack_canaries_are_enabled(application_configuration):
    assert application_configuration.get("CONFIG_STACK_CANARIES") == "y"


@pytest.mark.verifies("FW-19")
def test_application_has_no_heap(application_configuration):
    assert application_configuration.get("CONFIG_HEAP_MEM_POOL_SIZE", "0") == "0"


@pytest.mark.verifies("FW-19")
def test_null_pointer_accesses_fault(application_configuration):
    """An MPU region over the first bytes of the address space turns a null pointer access into a
    fatal error, which the fault service records, instead of an access to the start of b0."""
    assert application_configuration.get("CONFIG_NULL_POINTER_EXCEPTION_DETECTION_MPU") == "y"


@pytest.mark.verifies("FW-19")
def test_release_has_no_core_dump(application_configuration):
    """A core dump holds the stack of the faulting thread, which may hold secrets: the release keeps
    the compact fault report only."""
    assert "CONFIG_DEBUG_COREDUMP" not in application_configuration, "the core dump is built"


@pytest.mark.verifies("FW-04", "FW-05")
@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_TESSERA_FAULT",
        "CONFIG_TESSERA_FAULT_HANDLER",
        "CONFIG_TESSERA_FAULT_SUPERVISOR",
        "CONFIG_TESSERA_FAULT_WATCHDOG",
    ],
)
def test_release_records_faults_and_feeds_the_hardware_watchdog(application_configuration, symbol):
    """The fatal error handler records each fault, and the supervisor feeds the watchdog."""
    assert application_configuration.get(symbol) == "y"


@pytest.mark.verifies("FW-05")
def test_release_reboots_after_a_fatal_error(application_configuration):
    """Halting after a fatal error is for a debug probe: a badge in the field reboots."""
    assert "CONFIG_TESSERA_FAULT_HALT_ON_FATAL" not in application_configuration


@pytest.mark.verifies("FW-23")
def test_release_reads_the_fault_report_on_the_management_interface(application_configuration):
    assert application_configuration.get("CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_FAULT") == "y"


@pytest.mark.parametrize(
    "symbol",
    ["CONFIG_LOG", "CONFIG_PRINTK", "CONFIG_UART_CONSOLE", "CONFIG_ASSERT", "CONFIG_BOOT_BANNER"],
)
def test_release_has_no_console_output_logging_or_assertions(application_configuration, symbol):
    assert symbol not in application_configuration, f"{symbol} is enabled in the release image"


def test_release_has_no_uart_driver(application_configuration):
    """The debug UART is not initialised: no current in its peripheral, no interface on J3."""
    assert "CONFIG_UART_NRFX" not in application_configuration, "the UART driver is built"


@pytest.mark.verifies("SW-13")
def test_application_requests_the_bootloader_through_the_boot_mode(application_configuration):
    """The application sets the boot mode that MCUboot reads to enter recovery mode."""
    assert application_configuration.get("CONFIG_RETENTION_BOOT_MODE") == "y"


@pytest.mark.verifies("FW-13")
@pytest.mark.parametrize(
    "symbol",
    ["CONFIG_BOOTLOADER_MCUBOOT", "CONFIG_MCUBOOT_IMG_MANAGER", "CONFIG_TESSERA_UPDATE_REPORT"],
)
def test_application_confirms_its_image_and_reads_the_update_report(
    application_configuration, symbol
):
    """The application confirms an image in test mode through MCUboot, and reads the revert that
    MCUboot reports."""
    assert application_configuration.get(symbol) == "y"


@pytest.mark.verifies("FW-12")
@pytest.mark.parametrize(
    "symbol",
    [
        "CONFIG_TESSERA_SETTINGS_SERVICE",
        "CONFIG_TESSERA_SETTINGS_SERVICE_MODULE",
        "CONFIG_SETTINGS_NVS",
        "CONFIG_NVS_DATA_CRC",
        "CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_PARAMETER",
    ],
)
def test_runtime_parameters_are_kept_on_nvs_with_a_crc(application_configuration, symbol):
    """The settings service keeps the runtime parameters on NVS, with a CRC on each value, and the
    management interface sets them."""
    assert application_configuration.get(symbol) == "y"


@pytest.mark.verifies("FW-12")
def test_settings_storage_has_six_pages(application_configuration):
    """NVS uses the 6 pages of the 24 KB storage partition: one always stays erased for its garbage
    collector."""
    assert application_configuration.get("CONFIG_SETTINGS_NVS_SECTOR_COUNT") == "6"
