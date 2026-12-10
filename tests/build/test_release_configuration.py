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
