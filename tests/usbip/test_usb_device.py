# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The USB device of the badge on the Linux USB stack: enumeration, drivers, management port.

The tests share one firmware instance and one attached device (conftest.py), and run in file
order: the last one detaches and attaches the device again.
"""

import array
import fcntl
import os
import re
import termios
import time
import tty

import pytest

# Class, subclass and protocol, as sysfs shows them (hexadecimal, lowercase).
COMPOSITE_DEVICE_WITH_ASSOCIATIONS = ("ef", "02", "01")  # Miscellaneous, IAD
CDC_ACM_COMMUNICATION = "02/02/00"  # Communications, Abstract Control Model, no protocol
CDC_DATA = "0a/00/00"
CDC_ACM_DRIVER = "cdc_acm"
# bmAttributes: bit 7 is always set; self-powered (bit 6) and remote wakeup (bit 5) are not.
BUS_POWERED_WITHOUT_REMOTE_WAKEUP = "80"
SEND_TIMEOUT = 5.0  # seconds
DEVICE_ID_ARGUMENT = re.compile(r"--device_id=(\S+)")


def kconfig_string(configuration: dict[str, str], symbol: str) -> str:
    """Value of a string Kconfig symbol, without its quotes."""
    return configuration[symbol].strip('"')


def kconfig_hex(configuration: dict[str, str], symbol: str) -> str:
    """Value of a hex Kconfig symbol as sysfs shows a 16-bit field: 4 lowercase digits."""
    return f"{int(configuration[symbol], 16):04x}"


def management_interfaces(usb_device):
    """The communication and data interfaces of the management CDC ACM function."""
    by_class = {
        usb_device.interface_class(interface): interface for interface in usb_device.interfaces()
    }
    assert set(by_class) == {CDC_ACM_COMMUNICATION, CDC_DATA}, f"interfaces {sorted(by_class)}"
    return by_class[CDC_ACM_COMMUNICATION], by_class[CDC_DATA]


def bytes_waiting_to_be_sent(file_descriptor: int) -> int:
    """Bytes that the serial port driver has not sent to the device yet (TIOCOUTQ)."""
    count = array.array("i", [0])
    fcntl.ioctl(file_descriptor, termios.TIOCOUTQ, count)
    return count[0]


def test_linux_reads_the_identity_of_the_badge(usb_device, application_configuration):
    """Vendor and product IDs, release number and strings are those of the configuration."""
    configuration = application_configuration
    assert usb_device.attribute("idVendor") == kconfig_hex(
        configuration, "CONFIG_TESSERA_USB_TRANSPORT_VENDOR_ID"
    )
    assert usb_device.attribute("idProduct") == kconfig_hex(
        configuration, "CONFIG_TESSERA_USB_TRANSPORT_PRODUCT_ID"
    )
    assert usb_device.attribute("bcdDevice") == kconfig_hex(
        configuration, "CONFIG_TESSERA_USB_TRANSPORT_DEVICE_RELEASE"
    )
    assert usb_device.attribute("manufacturer") == kconfig_string(
        configuration, "CONFIG_TESSERA_USB_TRANSPORT_MANUFACTURER"
    )
    assert usb_device.attribute("product") == kconfig_string(
        configuration, "CONFIG_TESSERA_USB_TRANSPORT_PRODUCT"
    )


def test_serial_number_is_the_device_id_without_a_product_serial_number(
    usb_device, application_configuration
):
    """A unit without a product serial number gives its device ID, in hexadecimal digits."""
    arguments = kconfig_string(application_configuration, "CONFIG_NATIVE_EXTRA_CMDLINE_ARGS")
    device_id = int(DEVICE_ID_ARGUMENT.search(arguments).group(1), 0)
    assert usb_device.attribute("serial") == f"{device_id:08X}"


@pytest.mark.verifies("COM-03")
def test_linux_runs_the_device_at_full_speed(usb_device):
    assert usb_device.attribute("speed") == "12"


def test_device_is_a_composite_device_with_interface_associations(usb_device):
    assert (
        usb_device.attribute("bDeviceClass"),
        usb_device.attribute("bDeviceSubClass"),
        usb_device.attribute("bDeviceProtocol"),
    ) == COMPOSITE_DEVICE_WITH_ASSOCIATIONS


def test_configuration_is_bus_powered_at_100_milliamperes(usb_device):
    assert usb_device.attribute("bConfigurationValue") == "1"
    assert usb_device.attribute("bmAttributes") == BUS_POWERED_WITHOUT_REMOTE_WAKEUP
    assert usb_device.attribute("bMaxPower") == "100mA"


@pytest.mark.verifies("COM-04")
def test_management_interface_is_bound_to_the_standard_cdc_acm_driver(usb_device):
    """The CDC ACM class driver of Linux takes both interfaces: no vendor driver is needed."""
    communication, data = management_interfaces(usb_device)
    drivers = usb_device.wait_for_drivers()
    assert drivers[communication.name] == CDC_ACM_DRIVER
    assert drivers[data.name] == CDC_ACM_DRIVER


@pytest.mark.verifies("COM-04")
def test_management_port_sends_data_to_the_device(usb_device):
    """Bytes written to the serial port of the management interface reach the device."""
    communication, _ = management_interfaces(usb_device)
    usb_device.wait_for_drivers()
    port = f"/dev/{usb_device.tty_name(communication)}"
    file_descriptor = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        tty.setraw(file_descriptor)
        message = b"tessera\n"
        assert os.write(file_descriptor, message) == len(message)
        deadline = time.monotonic() + SEND_TIMEOUT
        while bytes_waiting_to_be_sent(file_descriptor) > 0:
            assert time.monotonic() < deadline, f"{port}: data not sent in {SEND_TIMEOUT} s"
            time.sleep(0.05)
    finally:
        os.close(file_descriptor)


def test_device_is_configured_again_after_a_new_attach(usb_device):
    """Detached and attached again, the device is enumerated and bound again."""
    usb_device.reattach()
    assert usb_device.attribute("bConfigurationValue") == "1"
    communication, data = management_interfaces(usb_device)
    drivers = usb_device.wait_for_drivers()
    assert drivers[communication.name] == CDC_ACM_DRIVER
    assert drivers[data.name] == CDC_ACM_DRIVER
