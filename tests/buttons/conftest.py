# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Button gestures of the application on native_sim, pressed through the shell (L2).

The Twister scenario tessera.application.buttons (app/sample.yaml) builds the debug application
for native_sim with app/native_sim_shell.conf and starts it for each test (the dut fixture of the
Twister pytest harness, function scope). The tests press BOOT and USER with the `input report`
shell command, which reports the key code of the button to the input subsystem as gpio-keys does,
and read the log of the application.

native_sim runs in real time, so the sleeps of the tests are the times of the presses. It has no
USB power: the application runs on battery.
"""

import time

import pytest

# Key event type (EV_KEY), and key code of each button: its zephyr,code, INPUT_KEY_0 for BOOT and
# INPUT_KEY_1 for USER (app/boards/native_sim.overlay).
KEY_EVENT_TYPE = 1
KEY_CODES = {"BOOT": 11, "USER": 2}

START_TIMEOUT = 10.0  # seconds
LOG_TIMEOUT = 5.0


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")


class Badge:
    """The application on native_sim, with its buttons pressed through the shell."""

    def __init__(self, dut) -> None:
        self.dut = dut

    def wait_for_log(self, text: str, timeout: float = LOG_TIMEOUT) -> None:
        """Wait for the next log line that contains the text."""
        self.dut.readlines_until(regex=text, timeout=timeout)

    def report(self, button: str, pressed: bool) -> None:
        """Report a change of a button, BOOT or USER, to the input subsystem."""
        value = 1 if pressed else 0
        self.dut.write(f"input report {KEY_EVENT_TYPE} {KEY_CODES[button]} {value}\n".encode())

    def press(self, button: str, held: float) -> None:
        """Press a button, hold it, release it."""
        self.report(button, True)
        time.sleep(held)
        self.report(button, False)

    def make_gesture(self, button: str, presses: list[tuple[float, float]]) -> None:
        """Press a button once per item of the sequence: the time the press is held, then the
        time before the next press."""
        for held, wait in presses:
            self.press(button, held)
            time.sleep(wait)

    def log_lines(self, duration: float) -> list[str]:
        """The log lines written within the time."""
        time.sleep(duration)
        return self.dut.readlines()


@pytest.fixture
def badge(dut) -> Badge:
    """The application, started on battery."""
    started = Badge(dut)
    started.wait_for_log("State: Init -> Run.Battery", timeout=START_TIMEOUT)
    return started
