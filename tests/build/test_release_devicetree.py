# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the devicetree of the release images.

The System OFF wake-up node of the application repeats lines that other devices own: these checks
keep the copies in step with their owners. The release overlay of MCUboot
(app/sysbuild/mcuboot_release.overlay) replaces the debug one, so its recovery interface and its
UART are checked too.
"""

import pytest

# Flash page of the security counter of the application: the last page of the flash
SECURITY_COUNTER_ADDRESS = 0xFF000
SECURITY_COUNTER_SIZE = 0x1000
# Flash page of the first valid verification key of MCUboot: the page before it
KEY_REVOCATION_ADDRESS = 0xFE000
KEY_REVOCATION_SIZE = 0x1000
# Settings storage: the pages before them
SETTINGS_ADDRESS = 0xF8000
SETTINGS_SIZE = 0x6000
# Update report: POWER.GPREGRET2 of the nRF52840, kept across resets
UPDATE_REPORT_REGISTER = 0x40000520
UPDATE_REPORT_SIZE = 1


def gpio_line(node, property_name: str, index: int = 0) -> tuple[str, int, int]:
    """A GPIO line of a node property: controller path, pin and flags."""
    specifier = node.props[property_name].val[index]
    return (specifier.controller.path, specifier.data["pin"], specifier.data["flags"])


@pytest.mark.verifies("FW-10")
def test_system_off_wake_up_lines_are_the_boot_button_and_the_nfc_interrupt(
    application_devicetree,
):
    nodes = application_devicetree.label2node
    wake_up = nodes["system_off_wake_up"]
    lines = {
        gpio_line(wake_up, "wake-up-gpios", index)
        for index in range(len(wake_up.props["wake-up-gpios"].val))
    }

    assert lines == {
        gpio_line(nodes["boot_button"], "gpios"),
        gpio_line(nodes["st25dv"], "gpo-gpios"),
    }


def test_release_mcuboot_has_no_uart(mcuboot_devicetree):
    """No console: the UART of the debug header is disabled in the release MCUboot images."""
    assert mcuboot_devicetree.label2node["uart0"].status == "disabled"


@pytest.mark.verifies("SW-13")
def test_mcuboot_serves_recovery_on_a_usb_cdc_acm_interface(mcuboot_devicetree):
    interface = mcuboot_devicetree.chosen_node("zephyr,uart-mcumgr")

    assert interface is not None, "no zephyr,uart-mcumgr chosen node"
    assert "zephyr,cdc-acm-uart" in interface.compats
    assert interface.parent is mcuboot_devicetree.label2node["zephyr_udc0"]


def partition_region(devicetree, label: str) -> tuple[int, int]:
    """Address and size of a flash partition, from its node label."""
    region = devicetree.label2node[label].regs[0]
    return (region.addr, region.size)


@pytest.mark.verifies("SW-04")
def test_security_counter_has_a_flash_page_of_its_own(application_devicetree, mcuboot_devicetree):
    # MCUboot writes the page: the settings storage of the application ends before it
    for devicetree in (application_devicetree, mcuboot_devicetree):
        assert partition_region(devicetree, "security_counter_partition") == (
            SECURITY_COUNTER_ADDRESS,
            SECURITY_COUNTER_SIZE,
        )
        assert partition_region(devicetree, "storage_partition") == (
            SETTINGS_ADDRESS,
            SETTINGS_SIZE,
        )


@pytest.mark.verifies("FW-24")
def test_key_revocation_has_a_flash_page_of_its_own(application_devicetree, mcuboot_devicetree):
    # MCUboot writes the page and write-protects it alone: it starts on a page boundary, between
    # the settings storage and the security counter
    for devicetree in (application_devicetree, mcuboot_devicetree):
        assert partition_region(devicetree, "key_revocation_partition") == (
            KEY_REVOCATION_ADDRESS,
            KEY_REVOCATION_SIZE,
        )


@pytest.mark.verifies("FW-13")
def test_update_report_is_a_retained_byte_of_its_own(application_devicetree, mcuboot_devicetree):
    # MCUboot writes the report and the application reads it: both see the same byte, apart from
    # the boot mode that the application writes for MCUboot
    for devicetree in (application_devicetree, mcuboot_devicetree):
        report = devicetree.label2node["update_report"]
        assert "zephyr,retention" in report.compats
        assert report.status == "okay"
        assert report.regs[0].size == UPDATE_REPORT_SIZE
        assert report.parent.regs[0].addr == UPDATE_REPORT_REGISTER
        assert report.parent is not devicetree.label2node["boot_mode0"].parent
