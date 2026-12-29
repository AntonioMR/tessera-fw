# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The access window and the security event log over USB/IP, for the tests on USB power.

`tessera access open` waits for the user: the tests answer its confirmation with a short press of
a button through the shell of the firmware (buttons.py), then read the whole log with `tessera log
read --json FILE`. The window is closed at the end of the block that opened it, also when a check
fails, so that the next test starts with it closed. The events of the session are counted by type
and detail: a repetition in the same start-up is merged into an earlier event, whose count grows,
rather than added as a new one.
"""

import contextlib
import json
import re
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

from buttons import press

# Logged by the application.
ACCESS_PENDING = r"application: Confirmation pending: management access"
ACCESS_OPEN = r"application: Access window open for \d+ s"
ACCESS_CLOSED_BY_THE_HOST = r"application: Access window closed: closed by the host"
LOG_TIMEOUT = 10.0  # seconds
WAIT_TIMEOUT = 60.0
# A service records its event once its operation ends, which can be after the response of the
# command: a read waits for it.
EVENT_TIMEOUT = 5.0
POLL_INTERVAL = 0.2
# Types of the events and their details (include/tessera/security_log.h).
EVENT_PIN_SETUP = 2
EVENT_PIN_WRONG = 3
EVENT_VCARD_CHANGED = 7
EVENT_PASSWORD_CHANGED = 8
EVENT_ACCESS_WINDOW = 14
PIN_TOKEN_USER = 1
OUTCOME_SUCCEEDED = 1
CHANGE_WRITTEN = 1
CHANGE_ERASED = 2
# smpmgr prints its tracebacks and objects with colours where the environment asks for them: the
# checks compare the text without them.
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def plain_text(*outputs: str) -> str:
    """The outputs of smpmgr, joined, without colour escape sequences."""
    return ANSI_ESCAPE.sub("", "".join(outputs))


def open_access_window(management_in_background, dut, button: str) -> None:
    """Ask for the access window and confirm it with a short press of the button."""
    process = management_in_background("tessera", "access", "open")
    dut.readlines_until(regex=ACCESS_PENDING, timeout=LOG_TIMEOUT)
    press(dut, button)
    stdout, stderr = process.communicate(timeout=WAIT_TIMEOUT)
    assert process.returncode == 0, plain_text(stdout, stderr)
    assert "Access window open, last request: confirmed" in stdout
    dut.readlines_until(regex=ACCESS_OPEN, timeout=LOG_TIMEOUT)


def close_access_window(management, dut) -> None:
    """Close the access window from the host."""
    result = management("tessera", "access", "close")
    assert result.returncode == 0, plain_text(result.stdout, result.stderr)
    dut.readlines_until(regex=ACCESS_CLOSED_BY_THE_HOST, timeout=LOG_TIMEOUT)


@contextlib.contextmanager
def access_window(management, management_in_background, dut, button: str = "BOOT") -> Iterator:
    """The access window, confirmed with a short press of the button, for the block: closed by
    the host at its end."""
    open_access_window(management_in_background, dut, button)
    try:
        yield
    finally:
        close_access_window(management, dut)


def read_log(management) -> dict:
    """The whole security log, as `tessera log read --json FILE` writes it."""
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "log.json"
        result = management("tessera", "log", "read", "--json", str(path))
        assert result.returncode == 0, plain_text(result.stdout, result.stderr)
        return json.loads(path.read_text(encoding="utf-8"))


def read_log_until(management, condition: Callable[[dict], bool]) -> dict:
    """Read the security log until it meets the condition, at most EVENT_TIMEOUT; return the last
    read."""
    deadline = time.monotonic() + EVENT_TIMEOUT
    while True:
        log = read_log(management)
        if condition(log) or time.monotonic() > deadline:
            return log
        time.sleep(POLL_INTERVAL)


def occurrences(log: dict, kind: int, detail: int) -> int:
    """Occurrences of the events of a type and a detail in the log, merged ones included."""
    return sum(
        event["count"]
        for event in log["events"]
        if event["type"] == kind and event["detail"] == detail
    )


def last_event(log: dict, kind: int, detail: int) -> dict:
    """The latest event of a type and a detail in the log."""
    events = [
        event for event in log["events"] if (event["type"], event["detail"]) == (kind, detail)
    ]
    assert events, f"no event of type {kind} and detail {detail}: {log}"
    return events[-1]
