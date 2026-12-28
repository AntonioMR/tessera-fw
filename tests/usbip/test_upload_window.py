# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The upload window over USB/IP: image uploads only after the user confirmed the window on a
button, BOOT or USER.

Scenario tessera.application.usbip.usb_powered (marker usb_powered): the tests press the buttons
with the `input report` shell command, and app/usbip_usb_powered.conf shortens the confirmation
timeout to 10 s and the upload window to 60 s. smpmgr requests the window with the plugin of the
badge groups (`tessera upload-window open`, which waits for the user), and uploads with its own
image group to the secondary slot of the flash simulator. native_sim has no bootloader: the
uploaded image is never installed.

The test image is a payload of 4 KB signed with the imgtool of MCUboot, without a key: a header,
the payload and the SHA-256 of the image. Over USB/IP an upload takes about 1 s per KB.
"""

import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
from buttons import multiple_press, password_gesture, press

pytestmark = pytest.mark.usb_powered

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
# imgtool of the MCUboot of the west workspace: next to Zephyr, or in deps/ of the workspace root.
IMGTOOL_LOCATIONS = [
    Path(os.environ.get("ZEPHYR_BASE", "/nonexistent")).parent / "bootloader" / "mcuboot",
    REPOSITORY_ROOT.parent / "deps" / "bootloader" / "mcuboot",
]
IMGTOOL_SCRIPT = Path("scripts") / "imgtool.py"
IMAGE_PAYLOAD_SIZE = 4096
IMAGE_VERSION = "1.2.3+4"
IMAGE_VERSION_SHOWN = "1.2.3.4"
# Partitions of the native_sim board: the header of MCUboot and the size of a slot.
IMAGE_HEADER_SIZE = "0x200"
SLOT_SIZE = "0x69000"
# smpmgr sends the upload chunks in messages of six lines, as many as the badge buffers.
LINE_BUFFERS = ("--line-buffers", "6")
SMPMGR_WAIT_TIMEOUT = 60.0  # seconds, for the commands that wait for the user

# Logged by the application.
CONFIRMATION_PENDING = r"application: Confirmation pending: upload window"
UPLOAD_WINDOW_OPEN = r"application: Upload window open for \d+ s"
UPLOAD_WINDOW_CLOSED_BY_UPLOAD = r"application: Upload window closed: upload completed"
CONFIRMATION_REJECTED = r"application: Confirmation rejected: upload window"
CONFIRMATION_TIMED_OUT = r"application: Confirmation timed out: upload window"
# Logged by the Input service once a gesture is recognised.
GESTURE_RECOGNISED = r"input_service: Gesture: {gesture} on {button}"
# Lines of the application that an ignored gesture must not give: an outcome or a typing.
GESTURE_EFFECTS = ("application: Gesture", "application: Confirmation", "Password of slot")
# Logged by the USB transport.
UPLOAD_REFUSED = r"usb_transport: Management command 1/1 refused: upload window closed"
UPLOAD_COMPLETE = r"usb_transport: Image upload complete"
LOG_TIMEOUT = 10.0  # seconds
# Time after a gesture for its outcome to appear in the log, if it has one.
OUTCOME_TIME = 0.5
# The application times the request out after CONFIG_TESSERA_APPLICATION_CONFIRMATION_TIMEOUT_S.
CONFIRMATION_TIMEOUT_LOG_TIMEOUT = 20.0
# smpmgr ends a refused upload with the generic SMP error of the response, by its number:
# MGMT_ERR_EACCESSDENIED.
UPLOAD_REFUSED_ERROR = "rc=11"
# smpmgr prints its tracebacks and objects with colours where the environment asks for them, as
# in CI: the escape sequences split the text, so the checks compare the text without them.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def plain_text(*outputs: str) -> str:
    """The outputs of smpmgr, joined, without colour escape sequences."""
    return ANSI_ESCAPE.sub("", "".join(outputs))


def assert_success(result) -> None:
    """smpmgr ended with status 0."""
    assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"


def wait_for_log(dut, regex: str, timeout: float = LOG_TIMEOUT) -> None:
    """Wait for a line of the firmware log."""
    dut.readlines_until(regex=regex, timeout=timeout)


def finish(process: subprocess.Popen) -> tuple[int, str]:
    """Wait for a background smpmgr; return its status and its whole output."""
    stdout, stderr = process.communicate(timeout=SMPMGR_WAIT_TIMEOUT)
    return process.returncode, plain_text(stdout, stderr)


@pytest.fixture(scope="module")
def test_image(tmp_path_factory) -> Path:
    """A signed MCUboot image of IMAGE_PAYLOAD_SIZE bytes of payload, version IMAGE_VERSION."""
    mcuboot = next((path for path in IMGTOOL_LOCATIONS if (path / IMGTOOL_SCRIPT).is_file()), None)
    if mcuboot is None:
        pytest.fail("no imgtool of MCUboot in the west workspace")
    directory = tmp_path_factory.mktemp("image")
    payload = directory / "payload.bin"
    payload.write_bytes(os.urandom(IMAGE_PAYLOAD_SIZE))
    image = directory / "image.bin"
    result = subprocess.run(
        [
            sys.executable,
            str(mcuboot / IMGTOOL_SCRIPT),
            "sign",
            "--header-size",
            IMAGE_HEADER_SIZE,
            "--pad-header",
            "--align",
            "4",
            "--version",
            IMAGE_VERSION,
            "--slot-size",
            SLOT_SIZE,
            str(payload),
            str(image),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, f"imgtool failed: {result.stdout}{result.stderr}"
    return image


def upload(management, image: Path) -> subprocess.CompletedProcess:
    """Upload an image to the secondary slot with smpmgr."""
    return management(*LINE_BUFFERS, "image", "upload", str(image))


@pytest.mark.verifies("FW-15")
def test_upload_is_refused_while_the_window_is_closed(management, dut, test_image):
    result = upload(management, test_image)

    assert result.returncode != 0, f"upload accepted: {result.stdout}"
    assert UPLOAD_REFUSED_ERROR in plain_text(result.stdout, result.stderr)
    wait_for_log(dut, UPLOAD_REFUSED)


@pytest.mark.verifies("FW-15", "SW-10")
@pytest.mark.parametrize("button", ["BOOT", "USER"])
def test_confirmed_window_takes_an_upload_that_closes_it(
    management, management_in_background, dut, test_image, button
):
    """A short press of either button confirms the window; the upload reaches the secondary slot
    and closes the window, which then refuses the next upload."""
    process = management_in_background("tessera", "upload-window", "open")
    wait_for_log(dut, CONFIRMATION_PENDING)
    press(dut, button)
    status, output = finish(process)
    assert status == 0, output
    assert "Upload window open, last request: confirmed" in output
    wait_for_log(dut, UPLOAD_WINDOW_OPEN)

    assert_success(upload(management, test_image))
    wait_for_log(dut, UPLOAD_COMPLETE)
    wait_for_log(dut, UPLOAD_WINDOW_CLOSED_BY_UPLOAD)

    state = management("image", "state-read")
    assert_success(state)
    assert f"version='{IMAGE_VERSION_SHOWN}'" in plain_text(state.stdout)
    result = management("tessera", "upload-window", "status")
    assert_success(result)
    assert "Upload window closed, last request: confirmed" in result.stdout
    assert upload(management, test_image).returncode != 0


@pytest.mark.verifies("FW-15", "SW-10")
@pytest.mark.parametrize("button", ["BOOT", "USER"])
def test_multiple_press_rejects_the_window(
    management, management_in_background, dut, test_image, button
):
    process = management_in_background("tessera", "upload-window", "open")
    wait_for_log(dut, CONFIRMATION_PENDING)
    multiple_press(dut, button)
    status, output = finish(process)

    assert status == 1, output
    assert "Upload window closed, last request: rejected" in output
    wait_for_log(dut, CONFIRMATION_REJECTED)
    assert upload(management, test_image).returncode != 0


@pytest.mark.verifies("FW-15")
def test_unanswered_window_request_times_out(management_in_background, dut):
    process = management_in_background("tessera", "upload-window", "open")
    wait_for_log(dut, CONFIRMATION_PENDING)
    status, output = finish(process)

    assert status == 1, output
    assert "Upload window closed, last request: timed out" in output
    wait_for_log(dut, CONFIRMATION_TIMED_OUT, timeout=CONFIRMATION_TIMEOUT_LOG_TIMEOUT)


@pytest.mark.verifies("SW-10")
def test_only_confirm_and_reject_act_while_the_window_request_is_pending(
    management_in_background, dut
):
    """While a confirmation is pending, the password gesture of USER types nothing and leaves the
    request pending; the multiple press of USER then rejects it."""
    process = management_in_background("tessera", "upload-window", "open")
    wait_for_log(dut, CONFIRMATION_PENDING)
    password_gesture(dut, "USER")
    wait_for_log(dut, GESTURE_RECOGNISED.format(gesture="password gesture", button="USER"))
    time.sleep(OUTCOME_TIME)
    lines = dut.readlines()
    assert not any(effect in line for line in lines for effect in GESTURE_EFFECTS), lines

    multiple_press(dut, "USER")
    status, output = finish(process)
    assert status == 1, output
    assert "Upload window closed, last request: rejected" in output
    wait_for_log(dut, CONFIRMATION_REJECTED)
