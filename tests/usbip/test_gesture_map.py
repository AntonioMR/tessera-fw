# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The gesture map with USB power: the gestures of BOOT and USER that act on nothing or are refused.

Scenario tessera.application.usbip.usb_powered (marker usb_powered): the application runs in Run on
USB power, and the tests press the buttons with the `input report` shell command. The other cells of
the USB column of the gesture map have their own tests: the passwords (test_password_keyboard.py),
confirm and reject (test_upload_window.py, test_token.py, test_security_key.py). The bootloader on
the extra-long press of BOOT reboots the badge: it is tested on Renode (tests/system/).
"""

import time

import pytest
from buttons import (
    double_press,
    extra_long_press,
    long_press,
    multiple_press,
    press,
    short_then_long_press,
)

# The USB device is attached to Linux first: its session fixture reads the start of the log.
pytestmark = [pytest.mark.usb_powered, pytest.mark.usefixtures("usb_device")]

# Logged by the Input service once a gesture is recognised.
GESTURE_RECOGNISED = r"input_service: Gesture: {gesture} on {button}"
# Lines of the application that a gesture without action must not give: an outcome, a typing or a
# change of state.
GESTURE_EFFECTS = (
    "application: Gesture",
    "application: Confirmation",
    "Password of slot",
    "application: State:",
)
LOG_TIMEOUT = 10.0  # seconds
# Time after a gesture for its outcome to appear in the log, if it has one.
OUTCOME_TIME = 0.5

# USB column of the gesture map: button, gesture, its name in the log, and the outcome that the
# application logs (None: no outcome). Confirm and reject act on nothing without a pending request.
# The BLE switches are refused until the BLE transport implements them.
USB_POWER_CELLS = [
    ("BOOT", press, "short press", None),
    ("BOOT", double_press, "double press", None),
    ("BOOT", long_press, "long press", "application: Gesture refused: BLE advertising on or off"),
    (
        "BOOT",
        short_then_long_press,
        "short then long press",
        "application: Gesture refused: BLE scanning on or off",
    ),
    ("BOOT", multiple_press, "multiple press", None),
    ("USER", press, "short press", None),
    ("USER", double_press, "double press", None),
    ("USER", long_press, "long press", None),
    ("USER", extra_long_press, "extra-long press", None),
    ("USER", short_then_long_press, "short then long press", None),
    ("USER", multiple_press, "multiple press", None),
]


@pytest.mark.verifies("SW-10")
@pytest.mark.parametrize(
    ("button", "gesture", "gesture_name", "outcome"),
    USB_POWER_CELLS,
    ids=[f"{button}-{name}" for button, _, name, _ in USB_POWER_CELLS],
)
def test_gesture_with_usb_power(dut, button, gesture, gesture_name, outcome):
    gesture(dut, button)
    dut.readlines_until(
        regex=GESTURE_RECOGNISED.format(gesture=gesture_name, button=button), timeout=LOG_TIMEOUT
    )

    if outcome is not None:
        dut.readlines_until(regex=outcome, timeout=LOG_TIMEOUT)
    else:
        time.sleep(OUTCOME_TIME)
        lines = dut.readlines()
        assert not any(effect in line for line in lines for effect in GESTURE_EFFECTS), lines
