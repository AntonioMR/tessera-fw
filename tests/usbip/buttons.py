# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Presses of BOOT and USER through the shell of the firmware, for the USB/IP tests on USB power.

The `input report` shell command (app/native_sim_shell.conf) reports a key event to the input
subsystem of the firmware, as gpio-keys does for the buttons of the badge. Each function makes one
gesture of the input service with a button, "BOOT" or "USER".
"""

import time

# Key event type (EV_KEY), and the zephyr,code of each button: INPUT_KEY_0 for BOOT and INPUT_KEY_1
# for USER (app/boards/native_sim.overlay).
EV_KEY = 0x01
KEY_CODES = {"BOOT": 11, "USER": 2}
# Times of the presses, in seconds, away from the thresholds of the input service: a short press,
# a long press (1 s to 3 s) and an extra-long press (5 s or more).
SHORT_PRESS = 0.1
LONG_PRESS = 1.5
EXTRA_LONG_PRESS = 5.5
# Below the sequence gap of the gestures (CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS, 400 ms).
GAP = 0.2
# Above the sequence gap, below the pause of the password gesture
# (CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS, 1500 ms).
PAUSE = 0.8


def report(dut, button: str, pressed: bool) -> None:
    """Report a change of a button to the input subsystem of the firmware."""
    dut.write(f"input report {EV_KEY} {KEY_CODES[button]} {1 if pressed else 0}\n".encode())


def press(dut, button: str, held: float = SHORT_PRESS) -> None:
    """A press of a button, held for the time: a short press by default."""
    report(dut, button, True)
    time.sleep(held)
    report(dut, button, False)


def double_press(dut, button: str) -> None:
    """Two short presses, within the sequence gap."""
    press(dut, button)
    time.sleep(GAP)
    press(dut, button)


def multiple_press(dut, button: str) -> None:
    """Three short presses, within the sequence gap: the multiple press."""
    double_press(dut, button)
    time.sleep(GAP)
    press(dut, button)


def long_press(dut, button: str) -> None:
    """One long press."""
    press(dut, button, LONG_PRESS)


def extra_long_press(dut, button: str) -> None:
    """One extra-long press, released after the threshold."""
    press(dut, button, EXTRA_LONG_PRESS)


def short_then_long_press(dut, button: str) -> None:
    """A short press, then a long press within the sequence gap."""
    press(dut, button)
    time.sleep(GAP)
    long_press(dut, button)


def password_gesture(dut, button: str) -> None:
    """The password gesture: a double press, a pause, a press. BOOT types slot 0, USER slot 2."""
    double_press(dut, button)
    time.sleep(PAUSE)
    press(dut, button)


def second_password_gesture(dut, button: str) -> None:
    """The second password gesture: a double press, a pause, a double press. BOOT types slot 1,
    USER slot 3."""
    double_press(dut, button)
    time.sleep(PAUSE)
    double_press(dut, button)
