# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The security event log over USB/IP: read only while the user opened the access window.

Scenario tessera.application.usbip (battery): the read is refused while the window is closed.
Scenario tessera.application.usbip.usb_powered (marker usb_powered): the tests confirm the access
window with a press of a button through the shell of the firmware (buttons.py), change the vCard
and a password with smpmgr, and find these changes in the log. The wrong PIN of the token, the
third change of the acceptance of the log, is in test_token.py, where the card has its PINs.

The firmware of the session keeps its log across the tests: the tests compare the occurrences of
their events before and after their changes (management_access.py).
"""

import pytest
from buttons import multiple_press
from management_access import (
    ACCESS_PENDING,
    CHANGE_ERASED,
    CHANGE_WRITTEN,
    EVENT_ACCESS_WINDOW,
    EVENT_PASSWORD_CHANGED,
    EVENT_VCARD_CHANGED,
    LOG_TIMEOUT,
    OUTCOME_SUCCEEDED,
    WAIT_TIMEOUT,
    access_window,
    last_event,
    occurrences,
    plain_text,
    read_log,
    read_log_until,
)

VCARD = b"BEGIN:VCARD\r\nVERSION:3.0\r\nN:Hopper;Grace;;;\r\nFN:Grace Hopper\r\nEND:VCARD\r\n"
PASSWORD_SLOT = 3
PASSWORD = "Log-test-1"
# smpmgr ends a command that the policy refuses with the generic SMP error of the response.
ACCESS_DENIED = "EACCESSDENIED"


def assert_success(result) -> None:
    """smpmgr ended with status 0."""
    assert result.returncode == 0, f"smpmgr failed: {plain_text(result.stdout, result.stderr)}"


def assert_read_refused(management) -> None:
    """The read of the log is refused: the access window is closed."""
    result = management("tessera", "log", "read")
    assert result.returncode == 1, result.stdout
    assert ACCESS_DENIED in plain_text(result.stdout, result.stderr)


@pytest.mark.verifies("FW-25")
def test_log_is_refused_while_the_access_window_is_closed(management):
    assert_read_refused(management)

    result = management("tessera", "access", "status")
    assert_success(result)
    assert "Access window closed, last request: none" in result.stdout


@pytest.mark.usb_powered
@pytest.mark.verifies("FW-25")
def test_changes_of_the_session_are_read_once_the_user_opens_the_access_window(
    management, management_in_background, dut, tmp_path
):
    """The vCard written and a password written then erased are in the log, after the access
    window that the user confirmed; the host closes the window, and the read is refused again."""
    vcard_file = tmp_path / "card.vcf"
    vcard_file.write_bytes(VCARD)
    with access_window(management, management_in_background, dut):
        before = read_log(management)
        vcards = occurrences(before, EVENT_VCARD_CHANGED, CHANGE_WRITTEN)
        passwords = occurrences(before, EVENT_PASSWORD_CHANGED, PASSWORD_SLOT)

        assert_success(management("tessera", "vcard", "write", str(vcard_file)))
        assert_success(
            management(
                "tessera",
                "password",
                "write",
                str(PASSWORD_SLOT),
                "--omitted",
                "0",
                "--stdin",
                standard_input=f"{PASSWORD}\n",
            )
        )
        assert_success(management("tessera", "password", "clear", str(PASSWORD_SLOT)))
        after = read_log_until(
            management,
            lambda log: occurrences(log, EVENT_VCARD_CHANGED, CHANGE_WRITTEN) > vcards
            and occurrences(log, EVENT_PASSWORD_CHANGED, PASSWORD_SLOT) > passwords + 1,
        )

    assert after["healthy"]
    assert occurrences(after, EVENT_VCARD_CHANGED, CHANGE_WRITTEN) == vcards + 1
    assert occurrences(after, EVENT_PASSWORD_CHANGED, PASSWORD_SLOT) == passwords + 2
    assert last_event(after, EVENT_PASSWORD_CHANGED, PASSWORD_SLOT)["value"] == CHANGE_ERASED
    assert occurrences(after, EVENT_ACCESS_WINDOW, OUTCOME_SUCCEEDED) >= 1
    sequences = [event["sequence"] for event in after["events"]]
    assert sequences == sorted(set(sequences)), "events by sequence number, each once"
    assert after["latest"] == sequences[-1]
    assert all(event["time"] == 0 for event in after["events"]), "no clock: time unknown"
    assert_read_refused(management)


@pytest.mark.usb_powered
@pytest.mark.verifies("FW-25", "SW-10")
def test_multiple_press_rejects_the_access_window(management, management_in_background, dut):
    process = management_in_background("tessera", "access", "open")
    dut.readlines_until(regex=ACCESS_PENDING, timeout=LOG_TIMEOUT)
    multiple_press(dut, "USER")
    stdout, stderr = process.communicate(timeout=WAIT_TIMEOUT)

    assert process.returncode == 1, plain_text(stdout, stderr)
    assert "Access window closed, last request: rejected" in stdout
    assert_read_refused(management)
