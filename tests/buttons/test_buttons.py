# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Gestures of BOOT and USER on the application on native_sim (see conftest.py)."""

import pytest

# Times of the presses, in seconds, away from the thresholds of the input service: a short press,
# a long press (1 s to 3 s), an extra-long press (5 s or more), a gap between two presses of a
# sequence (at most 400 ms) and the pause of the password gestures (400 ms to 1.5 s).
SHORT_PRESS = 0.1
LONG_PRESS = 1.5
EXTRA_LONG_PRESS = 5.5
GAP = 0.2
PAUSE = 0.8
# Gestures as sequences of presses: the time each press is held, then the time before the next.
GESTURES = {
    "short press": [(SHORT_PRESS, 0)],
    "double press": [(SHORT_PRESS, GAP), (SHORT_PRESS, 0)],
    "long press": [(LONG_PRESS, 0)],
    "password gesture": [(SHORT_PRESS, GAP), (SHORT_PRESS, PAUSE), (SHORT_PRESS, 0)],
    "second password gesture": [
        (SHORT_PRESS, GAP),
        (SHORT_PRESS, PAUSE),
        (SHORT_PRESS, GAP),
        (SHORT_PRESS, 0),
    ],
    "short then long press": [(SHORT_PRESS, GAP), (LONG_PRESS, 0)],
    "multiple press": [(SHORT_PRESS, GAP), (SHORT_PRESS, GAP), (SHORT_PRESS, 0)],
}
# Battery column of the gesture map, for each button and gesture: the outcome that the application
# logs, None for no outcome. Confirm and reject act on nothing without a pending request; the
# passwords and the BLE scanning are for USB power only; BLE advertising is refused until the BLE
# transport implements it. The extra-long presses have their own tests.
BATTERY_CELLS = [
    ("BOOT", "short press", None),
    ("BOOT", "double press", None),
    ("BOOT", "long press", "Gesture refused: BLE advertising on or off"),
    ("BOOT", "password gesture", None),
    ("BOOT", "second password gesture", None),
    ("BOOT", "short then long press", None),
    ("BOOT", "multiple press", None),
    ("USER", "short press", None),
    ("USER", "double press", None),
    ("USER", "long press", None),
    ("USER", "password gesture", None),
    ("USER", "second password gesture", None),
    ("USER", "short then long press", None),
    ("USER", "multiple press", None),
]
# Lines of the application that a gesture without action must not give: an outcome, a typing or a
# change of state.
GESTURE_EFFECTS = ("Gesture accepted", "Gesture refused", "Password of slot", "State:")
# Time after a gesture for its outcome to appear in the log, if it has one.
OUTCOME_TIME = 0.5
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


@pytest.mark.verifies("FR-09", "SW-10")
def test_extra_long_press_on_battery_does_not_enter_the_bootloader(badge):
    badge.report("BOOT", True)
    badge.wait_for_log("Gesture: extra-long press on BOOT", timeout=EXTRA_LONG_PRESS + 2)
    badge.report("BOOT", False)

    lines = badge.log_lines(1.0)
    assert not any("Gesture accepted" in line or "EnterBootloader" in line for line in lines)


@pytest.mark.verifies("SW-10")
@pytest.mark.parametrize(
    ("button", "gesture", "outcome"),
    BATTERY_CELLS,
    ids=[f"{button}-{gesture}" for button, gesture, _ in BATTERY_CELLS],
)
def test_gesture_on_battery(badge, button, gesture, outcome):
    badge.make_gesture(button, GESTURES[gesture])
    badge.wait_for_log(f"Gesture: {gesture} on {button}")

    if outcome is not None:
        badge.wait_for_log(outcome)
    else:
        lines = badge.log_lines(OUTCOME_TIME)
        assert not any(effect in line for line in lines for effect in GESTURE_EFFECTS), lines
