# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The password keyboard over USB/IP: the passwords that the gestures of BOOT and USER type, as
Linux reads them.

Scenario tessera.application.usbip.usb_powered (marker usb_powered): the application runs on USB
power with a paired secure element, and the tests press the buttons with the `input report` shell
command. The keyboard reports reach the HID driver of Linux, and the tests read the key events of
its event device (evdev). The trusted phone is never connected in this image: the badge types a
password without its last characters, and never Enter.

Before each gesture the test takes the event device for itself (EVIOCGRAB): no key reaches the
console or the desktop session of the host. Opening the event device needs root, as in CI.
"""

import fcntl
import os
import select
import struct
import threading
import time
from pathlib import Path

import pytest
from buttons import password_gesture, second_password_gesture

pytestmark = pytest.mark.usb_powered

# struct input_event of 64-bit Linux: struct timeval, then type, code and value.
INPUT_EVENT = struct.Struct("llHHi")
EVIOCGRAB = 0x40044590  # _IOW('E', 0x90, int)
INPUT_DEVICES = Path("/dev/input")
# Event types and codes (linux/input-event-codes.h).
EV_SYN = 0x00
EV_KEY = 0x01
EV_LED = 0x11
SYN_REPORT = 0
SYN_DROPPED = 3
LED_CAPSL = 0x01
KEY_PRESSED = 1
KEY_1 = 2
KEY_RIGHTBRACE = 27
KEY_A = 30
KEY_SEMICOLON = 39
KEY_LEFTSHIFT = 42
KEY_B = 48
KEY_SLASH = 53
KEY_RIGHTSHIFT = 54
KEY_RIGHTALT = 100
SHIFT_KEYS = {KEY_LEFTSHIFT, KEY_RIGHTSHIFT}
MODIFIER_KEYS = SHIFT_KEYS | {KEY_RIGHTALT}
BOOT_KEYBOARD = "03/01/01"  # HID, boot interface, keyboard protocol

# Slot 0: Spanish (Spain), the last 3 characters left out, Enter after the complete password.
PASSWORD = "Ab1-ñ*xyz"
OMITTED = 3
# The keys of "Ab1-ñ*" on a Spanish (Spain) keyboard: key code, and Shift held.
TYPED_KEYS = [
    (KEY_A, True),
    (KEY_B, False),
    (KEY_1, False),
    (KEY_SLASH, False),
    (KEY_SEMICOLON, False),
    (KEY_RIGHTBRACE, True),
]
# With Caps Lock on, the badge inverts Shift on the letters, ñ included.
TYPED_KEYS_WITH_CAPS_LOCK = [
    (KEY_A, False),
    (KEY_B, True),
    (KEY_1, False),
    (KEY_SLASH, False),
    (KEY_SEMICOLON, True),
    (KEY_RIGHTBRACE, True),
]
# Slot 1: no character left out, typed only while the trusted phone is connected.
PASSWORD_ONLY_WITH_THE_PHONE = "Zq7-Wt4"
# Slots 2 and 3, the slots of USER: Spanish (Spain), the last 3 characters left out, no Enter.
SLOT_2_PASSWORD = "ab1xyz"
SLOT_2_TYPED_KEYS = [(KEY_A, False), (KEY_B, False), (KEY_1, False)]
SLOT_3_PASSWORD = "BA1xyz"
SLOT_3_TYPED_KEYS = [(KEY_B, True), (KEY_A, True), (KEY_1, False)]
PASSWORDS = (
    PASSWORD,
    PASSWORD[:-OMITTED],
    PASSWORD_ONLY_WITH_THE_PHONE,
    SLOT_2_PASSWORD,
    SLOT_3_PASSWORD,
)

# Logged by the Input service once a gesture is recognised: its sequence of presses has ended, so
# the presses of the next test start a new one.
GESTURE_RECOGNISED = r"input_service: Gesture: {gesture} on {button}"
# Logged by the application. The password keyboard service logs the same outcome text first: the
# module prefix tells them apart, so that no outcome line is left for the next test.
PASSWORD_OUTCOME = r"application: Password of slot {slot} (not )?typed"
GESTURE_REFUSED = r"application: Gesture refused: type the password of slot {slot}"
LOG_TIMEOUT = 10.0  # seconds
EVENT_DEVICE_TIMEOUT = 10.0
# The events of a typing have all arrived once none has come for this long.
QUIET_TIME = 0.5
READ_INTERVAL = 0.05


def assert_success(result) -> None:
    """smpmgr ended with status 0."""
    assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"


def wait_for_log(dut, regex: str) -> list[str]:
    """Wait for a line of the firmware log; check that no line read shows a password."""
    lines = dut.readlines_until(regex=regex, timeout=LOG_TIMEOUT)
    for line in lines:
        for password in PASSWORDS:
            assert password not in line, "a password in the log"
    return lines


def keyboard_event_device(usb_device) -> Path:
    """The event device that Linux created for the password keyboard, for example
    /dev/input/event5."""
    usb_device.wait_for_drivers()
    deadline = time.monotonic() + EVENT_DEVICE_TIMEOUT
    while True:
        for interface in usb_device.interfaces():
            if usb_device.interface_class(interface) != BOOT_KEYBOARD:
                continue
            for node in sorted(interface.glob("*/input/input*/event*")):
                path = INPUT_DEVICES / node.name
                if path.exists():
                    return path
        if time.monotonic() > deadline:
            pytest.fail("no event device for the password keyboard")
        time.sleep(0.1)


class GrabbedKeyboard:
    """The event device of the password keyboard, taken for the test alone (EVIOCGRAB).

    Neither the console nor the desktop session of the host gets its keys meanwhile. A thread
    collects its events.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.events: list[tuple[int, int, int]] = []
        self.last_event_time = time.monotonic()
        self.stopping = threading.Event()
        self.reader = threading.Thread(target=self.read_events, daemon=True)
        self.descriptor = -1

    def __enter__(self) -> "GrabbedKeyboard":
        try:
            self.descriptor = os.open(self.path, os.O_RDWR | os.O_NONBLOCK)
        except PermissionError:
            # As for the other USB/IP prerequisites: a failure in CI, a skip elsewhere.
            reason = f"no access to {self.path}: the test needs root, as in CI"
            if os.environ.get("CI"):
                pytest.fail(reason)
            pytest.skip(reason)
        try:
            fcntl.ioctl(self.descriptor, EVIOCGRAB, 1)
        except OSError:
            os.close(self.descriptor)
            raise
        self.reader.start()
        return self

    def __exit__(self, *exception) -> None:
        self.stopping.set()
        self.reader.join()
        fcntl.ioctl(self.descriptor, EVIOCGRAB, 0)
        os.close(self.descriptor)

    def read_events(self) -> None:
        """Collect the events until the keyboard is released."""
        while not self.stopping.is_set():
            ready, _, _ = select.select([self.descriptor], [], [], READ_INTERVAL)
            if not ready:
                continue
            try:
                data = os.read(self.descriptor, INPUT_EVENT.size * 64)
            except BlockingIOError:
                continue
            for offset in range(0, len(data) - INPUT_EVENT.size + 1, INPUT_EVENT.size):
                _, _, event_type, code, value = INPUT_EVENT.unpack_from(data, offset)
                self.events.append((event_type, code, value))
            self.last_event_time = time.monotonic()

    def wait_until_quiet(self) -> None:
        """Wait until no event has arrived for QUIET_TIME."""
        while time.monotonic() - self.last_event_time < QUIET_TIME:
            time.sleep(READ_INTERVAL)

    def set_caps_lock(self, on: bool) -> None:
        """Switch the Caps Lock LED, as the host does: the HID driver sends it to the badge with
        a Set_Report request."""
        os.write(
            self.descriptor,
            INPUT_EVENT.pack(0, 0, EV_LED, LED_CAPSL, int(on))
            + INPUT_EVENT.pack(0, 0, EV_SYN, SYN_REPORT, 0),
        )

    def typed_keys(self) -> list[tuple[int, bool]]:
        """The keys pressed, other than the modifiers, each with Shift held or not.

        Within one report, up to SYN_REPORT, the modifiers change first: the boot keyboard report
        holds them before the keys. Autorepeat events (value 2) are not presses.
        """
        held: set[int] = set()
        keys = []
        report: list[tuple[int, int]] = []
        for event_type, code, value in self.events:
            assert (event_type, code) != (EV_SYN, SYN_DROPPED), "key events lost"
            if event_type == EV_KEY:
                report.append((code, value))
            elif (event_type, code) == (EV_SYN, SYN_REPORT):
                for key, key_value in report:
                    if key in MODIFIER_KEYS:
                        if key_value:
                            held.add(key)
                        else:
                            held.discard(key)
                keys.extend(
                    (key, bool(held & SHIFT_KEYS))
                    for key, key_value in report
                    if key not in MODIFIER_KEYS and key_value == KEY_PRESSED
                )
                report = []
        return keys


@pytest.fixture(scope="module")
def stored_passwords(management):
    """Slot 0 holds PASSWORD, which leaves out OMITTED characters; slot 1 holds a password typed
    only with the trusted phone; slots 2 and 3 hold the passwords of USER, which leave out OMITTED
    characters. Every password is erased at the end."""
    assert_success(management("tessera", "password", "clear-all", "--yes"))
    assert_success(
        management(
            "tessera",
            "password",
            "write",
            "0",
            "--omitted",
            str(OMITTED),
            "--layout",
            "es-ES",
            "--enter",
            "--stdin",
            standard_input=f"{PASSWORD}\n",
        )
    )
    assert_success(
        management(
            "tessera",
            "password",
            "write",
            "1",
            "--omitted",
            "0",
            "--stdin",
            standard_input=f"{PASSWORD_ONLY_WITH_THE_PHONE}\n",
        )
    )
    for slot, password in ((2, SLOT_2_PASSWORD), (3, SLOT_3_PASSWORD)):
        assert_success(
            management(
                "tessera",
                "password",
                "write",
                str(slot),
                "--omitted",
                str(OMITTED),
                "--layout",
                "es-ES",
                "--stdin",
                standard_input=f"{password}\n",
            )
        )
    yield
    assert_success(management("tessera", "password", "clear-all", "--yes"))


@pytest.fixture
def keyboard(usb_device):
    """The password keyboard, taken for the test, with Caps Lock off."""
    with GrabbedKeyboard(keyboard_event_device(usb_device)) as grabbed:
        grabbed.set_caps_lock(False)
        yield grabbed


def type_slot(dut, keyboard, button: str, gesture, gesture_name: str, slot: int) -> None:
    """Make the gesture of a slot with its button and wait for its outcome and for its last key
    events."""
    gesture(dut, button)
    wait_for_log(dut, GESTURE_RECOGNISED.format(gesture=gesture_name, button=button))
    lines = wait_for_log(dut, PASSWORD_OUTCOME.format(slot=slot))
    assert "not typed" not in lines[-1], lines[-1]
    keyboard.wait_until_quiet()


def type_slot_0(dut, keyboard) -> None:
    """Make the gesture of slot 0, the password gesture of BOOT, and wait for its outcome and for
    its last key events."""
    type_slot(dut, keyboard, "BOOT", password_gesture, "password gesture", 0)


@pytest.mark.verifies("FR-15")
def test_password_gesture_types_the_password_without_its_last_characters(
    stored_passwords, keyboard, dut
):
    """Without the trusted phone the badge types the password without its last characters, and
    never Enter, whatever the settings of the slot."""
    type_slot_0(dut, keyboard)

    assert keyboard.typed_keys() == TYPED_KEYS


@pytest.mark.verifies("FR-15")
def test_caps_lock_of_the_host_inverts_shift_on_the_letters(stored_passwords, keyboard, dut):
    """The LED report of the host reaches the badge, which types the same characters with Caps
    Lock on."""
    keyboard.set_caps_lock(True)
    try:
        type_slot_0(dut, keyboard)
    finally:
        keyboard.set_caps_lock(False)

    assert keyboard.typed_keys() == TYPED_KEYS_WITH_CAPS_LOCK


@pytest.mark.verifies("FR-15")
def test_password_typed_only_with_the_trusted_phone_is_refused_without_it(
    stored_passwords, keyboard, dut
):
    """A slot that leaves out no character types nothing while the trusted phone is not
    connected: the application refuses the gesture."""
    second_password_gesture(dut, "BOOT")
    wait_for_log(dut, GESTURE_RECOGNISED.format(gesture="second password gesture", button="BOOT"))
    wait_for_log(dut, GESTURE_REFUSED.format(slot=1))
    keyboard.wait_until_quiet()

    assert keyboard.typed_keys() == []


@pytest.mark.verifies("FR-15", "SW-10")
def test_password_gesture_of_user_types_slot_2(stored_passwords, keyboard, dut):
    type_slot(dut, keyboard, "USER", password_gesture, "password gesture", 2)

    assert keyboard.typed_keys() == SLOT_2_TYPED_KEYS


@pytest.mark.verifies("FR-15", "SW-10")
def test_second_password_gesture_of_user_types_slot_3(stored_passwords, keyboard, dut):
    type_slot(dut, keyboard, "USER", second_password_gesture, "second password gesture", 3)

    assert keyboard.typed_keys() == SLOT_3_TYPED_KEYS


@pytest.mark.verifies("FR-15")
def test_management_interface_lists_the_settings_never_the_passwords(stored_passwords, management):
    result = management("tessera", "password", "list")
    assert_success(result)

    assert "Slot 0: es-ES, 3 characters left out without the trusted phone, Enter" in result.stdout
    assert "Slot 1: es-ES, typed only with the trusted phone" in result.stdout
    assert "Slot 2: es-ES, 3 characters left out without the trusted phone" in result.stdout
    assert "Slot 3: es-ES, 3 characters left out without the trusted phone" in result.stdout
    for password in PASSWORDS:
        assert password not in result.stdout + result.stderr
