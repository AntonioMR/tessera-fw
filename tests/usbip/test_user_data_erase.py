# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The erase of the user data over USB/IP: `tessera erase request`, which needs the access window
open and a confirmation of its own.

Scenario tessera.application.usbip (battery): the request is refused while the window is closed.
Scenario tessera.application.usbip.usb_powered (marker usb_powered): the user rejects the erase
with a multiple press, and nothing is erased; the user confirms it, and smpmgr follows it to the
completed step, before the badge restarts.

The restart ends the firmware process: this test runs last (marker reboots_device) and detaches the
device while the badge is still in the completed step, which app/usbip_usb_powered.conf makes
longer. What the erase leaves in the devices, and the start-up after it, are checked by the
integration test tests/integration/user_data_erase/.
"""

import pytest
from buttons import multiple_press, press
from management_access import (
    LOG_TIMEOUT,
    WAIT_TIMEOUT,
    access_window,
    open_access_window,
    plain_text,
)

VCARD = b"BEGIN:VCARD\r\nVERSION:3.0\r\nN:Hamilton;Margaret;;;\r\nEND:VCARD\r\n"
# smpmgr ends a command that the policy refuses with the generic SMP error of the response.
ACCESS_DENIED = "EACCESSDENIED"
# Logged by the application.
ERASE_PENDING = r"application: Confirmation pending: user data erase"
ERASE_COMPLETED = r"application: User data erased"
STATE_ERASE_TO_REBOOT = r"State: Erase -> Reboot"
# Above the completed step of app/usbip_usb_powered.conf.
REBOOT_TIMEOUT = 20.0


def assert_success(result) -> None:
    """smpmgr ended with status 0."""
    assert result.returncode == 0, f"smpmgr failed: {plain_text(result.stdout, result.stderr)}"


def assert_erase_refused(management) -> None:
    """The erase request is refused: the access window is closed."""
    result = management("tessera", "erase", "request", "--yes")
    assert result.returncode == 1, result.stdout
    assert ACCESS_DENIED in plain_text(result.stdout, result.stderr)


def assert_erase_status(management, text: str) -> None:
    """The state of the erase, as `tessera erase status` shows it."""
    result = management("tessera", "erase", "status")
    assert_success(result)
    assert text in result.stdout


@pytest.fixture
def stored_vcard(management, tmp_path):
    """A vCard of the user in the NFC tag."""
    path = tmp_path / "card.vcf"
    path.write_bytes(VCARD)
    assert_success(management("tessera", "vcard", "write", str(path)))


@pytest.mark.verifies("REG-08", "FW-26")
def test_erase_is_refused_while_the_access_window_is_closed(management):
    assert_erase_refused(management)
    assert_erase_status(management, "No erase in progress; last request: none")


@pytest.mark.usb_powered
@pytest.mark.verifies("REG-08", "FW-26", "SW-10")
def test_multiple_press_rejects_the_erase(
    management, management_in_background, dut, stored_vcard, tmp_path
):
    """The user rejects the erase: the vCard is still there."""
    with access_window(management, management_in_background, dut):
        process = management_in_background("tessera", "erase", "request", "--yes")
        dut.readlines_until(regex=ERASE_PENDING, timeout=LOG_TIMEOUT)
        multiple_press(dut, "USER")
        stdout, stderr = process.communicate(timeout=WAIT_TIMEOUT)

    assert process.returncode == 1, plain_text(stdout, stderr)
    assert "No erase in progress; last request: rejected" in stdout

    copy = tmp_path / "read.vcf"
    assert_success(management("tessera", "vcard", "read", "--output", str(copy)))
    assert copy.read_bytes() == VCARD


@pytest.mark.usb_powered
@pytest.mark.reboots_device
@pytest.mark.verifies("REG-08", "FW-26")
def test_confirmed_erase_completes_and_restarts_the_badge(
    management, management_in_background, dut, usb_device, stored_vcard
):
    """The access window alone erases nothing: the erase waits for its own press of BOOT. smpmgr
    then ends with success, and the application restarts."""
    open_access_window(management_in_background, dut, "BOOT")
    try:
        process = management_in_background("tessera", "erase", "request", "--yes")
        dut.readlines_until(regex=ERASE_PENDING, timeout=LOG_TIMEOUT)
        press(dut, "BOOT")
        stdout, stderr = process.communicate(timeout=WAIT_TIMEOUT)

        assert process.returncode == 0, plain_text(stdout, stderr)
        assert "User data erased, the badge restarts; last request: confirmed" in stdout
        dut.readlines_until(regex=ERASE_COMPLETED, timeout=LOG_TIMEOUT)
        assert_erase_status(management, "User data erased, the badge restarts")
    finally:
        usb_device.detach()

    dut.readlines_until(regex=STATE_ERASE_TO_REBOOT, timeout=REBOOT_TIMEOUT)
