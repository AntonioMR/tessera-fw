# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the devicetree of the release images.

The System OFF wake-up node of the application repeats lines that other devices own: these checks
keep the copies in step with their owners. The release overlay of MCUboot
(app/sysbuild/mcuboot_release.overlay) replaces the debug one, so its recovery interface and its
UART are checked too. The frozen layout of the flash and of the RAM, with the retained region that
no image may use, is checked in every image that shares it.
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
# RAM of the nRF52840: 256 KB, of which the last 1 KB is the retained region of the board
RAM_ADDRESS = 0x20000000
RETAINED_RAM_ADDRESS = 0x2003FC00
RETAINED_RAM_SIZE = 0x400
# USER microswitch SW3: P0.27 to GND with a pull-up, key code INPUT_KEY_1
# (zephyr/dt-bindings/input/input-event-codes.h)
USER_BUTTON_PIN = 27
GPIO_ACTIVE_LOW = 0x1
INPUT_KEY_1 = 2


def gpio_line(node, property_name: str, index: int = 0) -> tuple[str, int, int]:
    """A GPIO line of a node property: controller path, pin and flags."""
    specifier = node.props[property_name].val[index]
    return (specifier.controller.path, specifier.data["pin"], specifier.data["flags"])


@pytest.mark.verifies("FW-10")
def test_system_off_wake_up_lines_are_the_buttons_and_the_nfc_interrupt(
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
        gpio_line(nodes["user_button"], "gpios"),
        gpio_line(nodes["st25dv"], "gpo-gpios"),
    }


@pytest.mark.verifies("SW-10")
def test_user_button_is_p0_27_active_low_with_its_key_code(application_devicetree):
    user_button = application_devicetree.label2node["user_button"]
    _, pin, flags = gpio_line(user_button, "gpios")

    assert pin == USER_BUTTON_PIN
    assert flags & GPIO_ACTIVE_LOW
    assert user_button.props["zephyr,code"].val == INPUT_KEY_1
    assert user_button.parent is application_devicetree.label2node["boot_button"].parent


@pytest.mark.verifies("FR-09")
def test_mcuboot_reads_the_boot_button_only(mcuboot_devicetree):
    """USER is no recovery button: the recovery hook of MCUboot reads mcuboot-button0."""
    nodes = mcuboot_devicetree.label2node

    assert "mcuboot-button0" in nodes["boot_button"].aliases
    assert not nodes["user_button"].aliases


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


@pytest.mark.verifies("FW-12")
def test_settings_storage_is_the_storage_partition(application_devicetree):
    # The settings storage of Zephyr and the erase of the settings service use the same partition
    partition = application_devicetree.chosen_node("zephyr,settings-partition")

    assert partition is application_devicetree.label2node["storage_partition"]
    assert partition_region(application_devicetree, "storage_partition") == (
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


@pytest.mark.verifies("FW-05", "FW-06")
def test_retained_ram_is_outside_the_ram_of_every_image(
    application_devicetree, bootloader_devicetree
):
    # The fault record lives in the retained region: no image may place data or a stack there,
    # so that a soft reset through b0 and MCUboot keeps it
    for devicetree in (application_devicetree, bootloader_devicetree):
        ram = devicetree.chosen_node("zephyr,sram").regs[0]
        retained = devicetree.label2node["retained_ram"]
        assert (ram.addr, ram.size) == (RAM_ADDRESS, RETAINED_RAM_ADDRESS - RAM_ADDRESS)
        assert (retained.regs[0].addr, retained.regs[0].size) == (
            RETAINED_RAM_ADDRESS,
            RETAINED_RAM_SIZE,
        )
        assert retained.props["zephyr,memory-region"].val == "RetainedMem"


@pytest.mark.verifies("FW-05", "FW-06")
def test_only_the_application_keeps_the_retained_ram_powered_in_system_off(
    application_devicetree, bootloader_devicetree
):
    # Zephyr enables the System OFF retention of the enabled retained-RAM devices: the application
    # needs it, the bootloaders save the code of the driver
    assert application_devicetree.label2node["retained_ram_device"].status == "okay"
    assert bootloader_devicetree.label2node["retained_ram_device"].status == "disabled"
