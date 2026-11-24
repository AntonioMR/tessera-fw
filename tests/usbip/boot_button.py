# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""BOOT presses through the shell of the firmware, for the USB/IP tests on USB power.

The `input report` shell command (app/native_sim_shell.conf) reports a key event to the input
subsystem of the firmware, as gpio-keys does for the button of the badge.
"""

import time

# Key event type (EV_KEY) and the zephyr,code of BOOT, INPUT_KEY_0 (app/boards/native_sim.overlay).
EV_KEY = 0x01
BOOT_KEY_CODE = 11
SHORT_PRESS = 0.1  # seconds
# Below the sequence gap of the gestures (CONFIG_TESSERA_INPUT_SERVICE_SEQUENCE_GAP_MS, 400 ms).
GAP = 0.2
# Above the sequence gap, below the pause of the password gesture
# (CONFIG_TESSERA_INPUT_SERVICE_PASSWORD_PAUSE_MS, 1500 ms).
PAUSE = 0.8


def report_boot(dut, pressed: bool) -> None:
    """Report a change of BOOT to the input subsystem of the firmware."""
    dut.write(f"input report {EV_KEY} {BOOT_KEY_CODE} {1 if pressed else 0}\n".encode())


def press_boot(dut) -> None:
    """A short press of BOOT."""
    report_boot(dut, True)
    time.sleep(SHORT_PRESS)
    report_boot(dut, False)


def double_press_boot(dut) -> None:
    """Two short presses of BOOT, within the sequence gap."""
    press_boot(dut)
    time.sleep(GAP)
    press_boot(dut)


def multiple_press_boot(dut) -> None:
    """Three short presses of BOOT, within the sequence gap: the multiple press."""
    double_press_boot(dut)
    time.sleep(GAP)
    press_boot(dut)


def password_gesture(dut) -> None:
    """The password gesture of BOOT: a double press, a pause, a press. Types slot 0."""
    double_press_boot(dut)
    time.sleep(PAUSE)
    press_boot(dut)


def second_password_gesture(dut) -> None:
    """The second password gesture of BOOT: a double press, a pause, a double press. Types
    slot 1."""
    double_press_boot(dut)
    time.sleep(PAUSE)
    double_press_boot(dut)
