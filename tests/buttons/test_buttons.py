# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Gestures of BOOT and USER on the application on native_sim (see conftest.py)."""

import pytest

# Times of the presses, in seconds, away from the thresholds of the input service: a short press,
# a long press (1 s to 3 s) and an extra-long press (5 s or more).
SHORT_PRESS = 0.1
LONG_PRESS = 1.5
EXTRA_LONG_PRESS = 5.5
# Time during which USER stays held after its extra-long press is recognised: within the accepted
# one-shot of LED-2 (500 ms), so that the power-off waits for LED-2 and its log lines come out
# before native_sim exits. The harness drops the output that it has not read when the process
# ends. The longer hold is tested on Renode.
HELD_AFTER_THE_GESTURE = 0.3


@pytest.mark.verifies("SW-10", "FW-10", "FW-09")
def test_extra_long_press_of_user_on_battery_enters_deep_sleep_at_its_release(badge):
    badge.report("USER", True)
    badge.wait_for_log("Gesture: extra-long press on USER", timeout=EXTRA_LONG_PRESS + 2)
    badge.wait_for_log("Gesture accepted: deep sleep")
    badge.wait_for_log("Deep sleep at the release of the button")
    # USER is still held: armed, it would wake the badge at once.
    lines = badge.log_lines(HELD_AFTER_THE_GESTURE)
    assert not any("SystemOff" in line for line in lines)

    badge.report("USER", False)
    badge.wait_for_log("State: Run.Battery -> SystemOff")
    # The services quiesce first: LED-2 ends the accepted one-shot. native_sim has no System OFF
    # and ends with a reboot instead.
    badge.wait_for_log("Entering System OFF")
    badge.wait_for_log("System OFF not available: rebooting")


@pytest.mark.verifies("SW-10")
def test_long_press_is_refused_while_ble_advertising_cannot_be_switched(badge):
    badge.press("BOOT", LONG_PRESS)

    badge.wait_for_log("Gesture: long press on BOOT")
    badge.wait_for_log("Gesture refused: BLE advertising on or off")


@pytest.mark.verifies("FR-09", "SW-10")
def test_extra_long_press_on_battery_does_not_enter_the_bootloader(badge):
    badge.report("BOOT", True)
    badge.wait_for_log("Gesture: extra-long press on BOOT", timeout=EXTRA_LONG_PRESS + 2)
    badge.report("BOOT", False)

    lines = badge.log_lines(1.0)
    assert not any("Gesture accepted" in line or "EnterBootloader" in line for line in lines)


def test_short_press_without_a_pending_request_has_no_outcome(badge):
    badge.press("BOOT", SHORT_PRESS)

    badge.wait_for_log("Gesture: short press on BOOT")
    lines = badge.log_lines(0.5)
    assert not any("Gesture accepted" in line or "Gesture refused" in line for line in lines)
