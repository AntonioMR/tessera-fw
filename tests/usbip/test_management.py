# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The management interface over USB/IP: SMP commands from smpmgr on the serial port of Linux.

smpmgr runs as a host tool would, on the serial port that the CDC ACM driver of Linux created,
with the plugin of the badge groups (scripts/smpmgr/). The firmware log shows how the application
takes the requests.

On native_sim nothing publishes the power source yet, so the application runs on battery and
ignores a bootloader request: the test checks that the request reaches the application.

A reboot ends the firmware process, and with it the USB/IP connection: the reset tests detach
the device as soon as smpmgr has its response (fixture management_reset), and run last (marker
reboots_device).
"""

import time

import pytest

# Logged by the application.
STATE_RUN_TO_REBOOT = r"State: Run\.\S+ -> Reboot"
STATE_ERROR_TO_REBOOT = r"State: Error -> Reboot"
STATE_INIT_TO_ERROR = r"State: Init -> Error"
BOOTLOADER_IGNORED_ON_BATTERY = r"Bootloader request ignored on battery"
# Logged by the USB transport.
VCARD_WRITTEN = r"vCard written on the management interface"
LOG_TIMEOUT = 10.0  # seconds
# The reboot comes CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS after the response.
REBOOT_TIMEOUT = 20.0
# The stacks are measured at the first check period of the supervisor (5 s on battery) after the
# stable-boot time, 10 s in usbip.conf.
STACKS_TIMEOUT = 30.0
STACKS_POLL_INTERVAL = 2.0

ECHO_MESSAGE = "tessera"
VCARD = (
    b"BEGIN:VCARD\r\n"
    b"VERSION:3.0\r\n"
    b"N:Lovelace;Ada;;;\r\n"
    b"FN:Ada Lovelace\r\n"
    b"EMAIL:ada@example.com\r\n"
    b"END:VCARD\r\n"
)
VCARD_SIZE_MAX = 483


def largest_vcard() -> bytes:
    """A vCard of exactly VCARD_SIZE_MAX bytes, padded in a NOTE property."""
    head = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lovelace\r\nNOTE:"
    tail = b"\r\nEND:VCARD\r\n"
    return head + b"x" * (VCARD_SIZE_MAX - len(head) - len(tail)) + tail


def assert_success(result) -> None:
    """smpmgr ended with status 0."""
    assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"


def read_vcard(management, path) -> bytes:
    """Read the vCard of the badge into a file and return it."""
    result = management("tessera", "vcard", "read", "--output", str(path))
    assert_success(result)
    return path.read_bytes()


@pytest.mark.verifies("COM-04")
def test_management_interface_answers_an_echo(management):
    """The SMP server of the badge answers on the CDC ACM port that Linux created."""
    result = management("os", "echo", ECHO_MESSAGE)
    assert_success(result)
    assert ECHO_MESSAGE in result.stdout


@pytest.mark.verifies("FR-03")
def test_vcard_written_over_usb_reads_back(management, dut, tmp_path):
    """A vCard written on the management interface is in the NFC tag and reads back."""
    vcard_file = tmp_path / "card.vcf"
    vcard_file.write_bytes(VCARD)

    assert_success(management("tessera", "vcard", "write", str(vcard_file)))
    dut.readlines_until(regex=VCARD_WRITTEN, timeout=LOG_TIMEOUT)

    assert read_vcard(management, tmp_path / "read.vcf") == VCARD


@pytest.mark.verifies("FR-03")
def test_largest_vcard_written_over_usb_reads_back(management, tmp_path):
    """A vCard of the largest size that the tag holds fits in one message each way."""
    vcard = largest_vcard()
    assert len(vcard) == VCARD_SIZE_MAX
    vcard_file = tmp_path / "card.vcf"
    vcard_file.write_bytes(vcard)

    assert_success(management("tessera", "vcard", "write", str(vcard_file)))

    assert read_vcard(management, tmp_path / "read.vcf") == vcard


def test_vcard_erased_over_usb_reads_back_empty(management, tmp_path):
    vcard_file = tmp_path / "card.vcf"
    vcard_file.write_bytes(VCARD)
    assert_success(management("tessera", "vcard", "write", str(vcard_file)))

    assert_success(management("tessera", "vcard", "erase"))

    assert read_vcard(management, tmp_path / "read.vcf") == b""


def test_bootloader_request_reaches_the_application(management, dut):
    """The application takes the request: on battery it ignores it (USB power only)."""
    result = management("tessera", "bootloader")
    assert_success(result)
    assert "Bootloader requested" in result.stdout

    dut.readlines_until(regex=BOOTLOADER_IGNORED_ON_BATTERY, timeout=LOG_TIMEOUT)


@pytest.mark.verifies("FW-05", "FW-23")
def test_fault_report_is_read_over_usb(management):
    """The fault report of a start-up without a fault gives its reset reason, and no fault."""
    result = management("tessera", "fault", "report")
    assert_success(result)
    assert "Reset reason:" in result.stdout
    assert "Last fault: none" in result.stdout


@pytest.mark.verifies("MU-04")
def test_version_is_read_over_usb(management, version_record):
    """The version command gives the version information of the build under test: its version,
    commit and branch, the hardware revision of the straps, and no bootloader on native_sim."""
    result = management("tessera", "version")
    assert_success(result)

    record = version_record
    version = f"{record['version']}.{record['subversion']}.{record['revision']}"
    assert f"Firmware: application {version}, " in result.stdout
    if record["commit"]:
        assert f"commit {record['commit'][:8]} of " in result.stdout
    assert f"branch {record['branch'] or 'none'}, " in result.stdout
    assert "Hardware revision: 0" in result.stdout
    assert "Bootloader: none" in result.stdout


@pytest.mark.verifies("FW-21")
def test_stacks_are_measured_once_the_boot_is_stable(management):
    """Once the application has stayed in Run for the stable-boot time, the stack uses of the
    module queues and of the supervisor are read over USB."""
    deadline = time.monotonic() + STACKS_TIMEOUT
    while True:
        result = management("tessera", "fault", "stacks")
        assert_success(result)
        if "not measured yet" not in result.stdout or time.monotonic() > deadline:
            break
        time.sleep(STACKS_POLL_INTERVAL)

    assert "application:" in result.stdout
    assert "supervisor:" in result.stdout


@pytest.mark.reboots_device
def test_reset_reboots_the_application(management_reset, dut):
    """The reset is answered, then the application reboots through its Reboot state."""
    assert_success(management_reset())

    dut.readlines_until(regex=STATE_RUN_TO_REBOOT, timeout=REBOOT_TIMEOUT)


@pytest.mark.error_state
@pytest.mark.verifies("FW-23")
def test_error_state_keeps_the_management_interface(management, dut):
    """In the Error state the management interface answers, and the bootloader request reaches the
    application; the vCard commands are refused."""
    dut.readlines_until(regex=STATE_INIT_TO_ERROR, timeout=LOG_TIMEOUT)

    result = management("os", "echo", ECHO_MESSAGE)
    assert_success(result)
    assert ECHO_MESSAGE in result.stdout

    result = management("tessera", "vcard", "erase")
    assert result.returncode == 1
    assert "EBADSTATE" in result.stderr

    assert_success(management("tessera", "bootloader"))
    dut.readlines_until(regex=BOOTLOADER_IGNORED_ON_BATTERY, timeout=LOG_TIMEOUT)


@pytest.mark.error_state
@pytest.mark.verifies("MU-04", "FW-23")
def test_error_state_gives_the_version(management):
    """In the Error state the version command still answers, and tells why: the image is built
    for hardware revision 1, the straps of the board read 0."""
    result = management("tessera", "version")
    assert_success(result)
    assert "Firmware: application " in result.stdout
    assert ", hardware revision 1" in result.stdout
    assert "Hardware revision: 0" in result.stdout


@pytest.mark.error_state
@pytest.mark.verifies("FW-23")
def test_error_state_gives_the_fault_report(management):
    """In the Error state the fault report still answers: the badge tells why it is there. It
    answers in Init too, should the test run before the application reaches Error."""
    result = management("tessera", "fault", "report")
    assert_success(result)
    assert "Reset reason:" in result.stdout


@pytest.mark.error_state
@pytest.mark.reboots_device
@pytest.mark.verifies("FW-23")
def test_error_state_is_left_by_a_reset(management_reset, dut):
    """A reset on the management interface takes the application out of the Error state."""
    assert_success(management_reset())

    dut.readlines_until(regex=STATE_ERROR_TO_REBOOT, timeout=REBOOT_TIMEOUT)
