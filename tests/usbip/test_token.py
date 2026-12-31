# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The token over USB/IP: pcscd and libccid drive the CCID interface, as on a Linux host.

Scenario tessera.application.usbip.usb_powered (marker usb_powered): the application runs in Run,
and the token answers the command APDUs. Scenario tessera.application.usbip.error (marker
error_state): the application is in the Error state, and the reader has no card.

pcscd of the development container runs for the tests of this module. It starts after the attach:
the container has no udev, so pcscd finds the reader among the USB devices when it starts, not
through a hotplug event. It runs as root, through sudo for the developer, to open the USB device,
and without polkit, which the container does not run. libccid binds the reader through the test
IDs 1209:0001, which the image adds to its Info.plist. The tests talk to the card through
scripts/pcsc_client.py, with pyscard in the test venv (test-python), as GnuPG and OpenSC talk to a
card through pcscd.

pcscd of the container sees every USB device of the host: while it runs, it also takes the other
smart card readers plugged into the host.

LED-3 follows the session of the card as pcscd drives it: pcscd powers on the card when it finds
the reader and powers it off after its grace period (5 s), powers it on when a client connects,
and powers it off when the client disconnects (SCARD_UNPOWER_CARD, as scripts/pcsc_client.py does).
The tests read the lines that the LED service logs when LED-3 turns on and off.

The OpenPGP card from its first use to its factory reset, as a host uses it: the PINs set
through the management interface with smpmgr, the keys generated and used with command APDUs,
the user interaction flag and TERMINATE DF confirmed on BOOT through the shell. The host checks
the signatures and the shared secrets with the cryptography package of the Python of the tests.
These tests run after those of the factory state, in their order, and leave the card in its
factory state. A wrong PIN is read back from the security event log, through the access window
that BOOT confirms (management_access.py).
"""

import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from buttons import multiple_press, press
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from management_access import (
    EVENT_PIN_SETUP,
    EVENT_PIN_WRONG,
    OUTCOME_SUCCEEDED,
    PIN_TOKEN_USER,
    access_window,
    last_event,
    occurrences,
    read_log,
    read_log_until,
)

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
PCSC_CLIENT = REPOSITORY_ROOT / "scripts" / "pcsc_client.py"
TEST_PYTHON = "test-python"
PCSCD = "pcscd"
READER_TIMEOUT = 30.0  # seconds
CLIENT_TIMEOUT = 60.0
STOP_TIMEOUT = 10.0
LOG_TIMEOUT = 10.0
POLL_INTERVAL = 0.5

# Name of the reader, from the Info.plist of libccid.
READER_NAME = "Tessera Badge"
# Answer to reset of the token: T=1, IFSC 254, BWI 4, CWI 5, and the historical bytes of the card,
# whose status indicator 05 announces TERMINATE DF and ACTIVATE FILE.
ANSWER_TO_RESET = "3b8a8131fe4500318073800180059000d7"
# SELECT of the OpenPGP application by its DF name, and GET DATA of its application related data.
SELECT_OPENPGP = "00a4040006d27600012401"
GET_DATA = "00ca006e00"
# Status words of the card.
SUCCESS = "9000"
# The application related data (6E) of a card in its factory state, with NIST P-256 keys: 255
# bytes, the longest answer of the card in one response APDU but the certificates.
APPLICATION_RELATED_DATA_HEADER = "6e81fc"
APPLICATION_RELATED_DATA_SIZE = 255
# Above the 3.8 s after which the CCID driver of pcscd gives up a read without a time extension.
LONG_LATENCY_MS = 5000
# The firmware times the delay with its simulated clock, which can run a little faster than the
# clock of pcsc_client.py while it catches up with the host.
LONG_LATENCY_MEASURED = 0.95 * LONG_LATENCY_MS / 1000  # seconds
# Logged by the shell command of the token when it sets a latency.
LATENCY_SET = "Token latency {} ms"
# Logged by the LED service when LED-3 turns on and off: not for the pulses of the commands.
LED3_ON = r"led: LED-3 on"
LED3_OFF = r"led: LED-3 off"
# Longest wait for the power-off of the card by pcscd: its grace period of 5 s, and a margin.
PCSCD_GRACE_TIMEOUT = 10.0  # seconds
# Time LED-3 stays on in a test, and the longest wait for it to turn off when nothing is pending.
LED3_HOLD_TIME = 1.0
# Time after the end of a session in which LED-3 must not turn off while a write is pending.
LED3_WAIT_CHECK_TIME = 0.5
# The write delay of the parameters in this image (app/usbip_usb_powered.conf), and a margin: then
# nothing waits to be written.
SETTLE_TIME = 3.5
# Logged by the application when a parameter is set on the management interface.
INACTIVITY_SET = r"Parameter inactivity_timeout_s set to 600 on the management interface"

# PINs of the tests, and the wrong PIN with which GnuPG blocks PW1 and PW3 before a factory reset.
USER_PIN = b"123456"
WRONG_USER_PIN = b"654321"
ADMIN_PIN = b"12345678"
GNUPG_WRONG_PIN = b"\x40" * 32
PIN_RETRIES = 3
# Logged by the application when the token asks the user for a confirmation.
SETUP_PENDING = r"application: Confirmation pending: token setup"
USER_PRESENCE_PENDING = r"application: Confirmation pending: user presence"
TOKEN_RESET_PENDING = r"application: Confirmation pending: token reset"
# Text of `smpmgr ... tessera token state` for each state of the card.
STATE_OPERATIONAL = "PINs set"
STATE_FACTORY = "factory state"
STATE_TIMEOUT = 20.0  # seconds
# Command headers (CLA INS P1 P2) and data of the OpenPGP card.
VERIFY_SIGNATURE_PIN = "00200081"
VERIFY_USER_PIN = "00200082"
VERIFY_ADMIN_PIN = "00200083"
GENERATE = "00478000"
READ_PUBLIC_KEY = "00478100"
SIGN = "002a9e9a"
DECIPHER = "002a8086"
AUTHENTICATE = "00880000"
PUT_DATA = "00da00"
TERMINATE_DF = "00e60000"
ACTIVATE_FILE = "00440000"
SIGNATURE_KEY = bytes.fromhex("b600")
DECRYPTION_KEY = bytes.fromhex("b800")
AUTHENTICATION_KEY = bytes.fromhex("a400")
ATTRIBUTES_DECRYPTION = "c2"
CURVE25519_ATTRIBUTES = bytes.fromhex("122b060104019755010501")
USER_INTERACTION_SIGNATURE = "d6"
USER_INTERACTION_ON = bytes.fromhex("0120")
# Status words of the card.
SECURITY_STATUS_NOT_SATISFIED = "6982"
AUTHENTICATION_BLOCKED = "6983"
CONDITIONS_NOT_SATISFIED = "6985"
NOT_CONFIRMED = "6600"
# Hash that the tests sign: SHA-256, as GnuPG sends it for a NIST P-256 key.
MESSAGE = b"Tessera OpenPGP card"
DIGEST = hashlib.sha256(MESSAGE).digest()
P256_COORDINATE_SIZE = 32

# Log of the pcscd of the tests, which the fixture sets: the failure messages show it, as libccid
# writes there why a transaction failed.
pcscd_log: Path | None = None


def unavailable(reason: str) -> None:
    """As for the other USB/IP prerequisites: a failure in CI, a skip elsewhere."""
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def pcsc_client(*arguments: str) -> tuple[int, dict]:
    """Run scripts/pcsc_client.py; return its exit status and its JSON output."""
    result = subprocess.run(
        [TEST_PYTHON, str(PCSC_CLIENT), *arguments],
        capture_output=True,
        text=True,
        timeout=CLIENT_TIMEOUT,
        check=False,
    )
    assert result.stdout, f"no output: {result.stderr}"
    return result.returncode, json.loads(result.stdout)


def wait_for_reader(process: subprocess.Popen, log_path: Path) -> None:
    """Wait until pcscd lists the reader of the badge."""
    deadline = time.monotonic() + READER_TIMEOUT
    while True:
        if process.poll() is not None:
            pytest.fail(f"pcscd ended ({process.returncode}): {log_path.read_text()}")
        status, output = pcsc_client("readers")
        if status == 0 and any(READER_NAME in reader for reader in output["readers"]):
            return
        if time.monotonic() > deadline:
            pytest.fail(f"pcscd lists no reader of the badge: {output}, {log_path.read_text()}")
        time.sleep(POLL_INTERVAL)


@pytest.fixture(scope="module")
def pcscd(usb_device, tmp_path_factory):
    """pcscd of the container, started after the attach, stopped at the end of the module."""
    missing = [tool for tool in (PCSCD, TEST_PYTHON) if shutil.which(tool) is None]
    if missing:
        unavailable(f"not installed (development image): {', '.join(missing)}")

    usb_device.wait_for_drivers()
    command = [PCSCD, "--foreground", "--disable-polkit", "--info"]
    if os.geteuid() != 0:
        command = ["sudo", "--non-interactive", *command]
    global pcscd_log
    log_path = tmp_path_factory.mktemp("pcscd") / "pcscd.log"
    pcscd_log = log_path
    with log_path.open("w") as log:
        process = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
    try:
        wait_for_reader(process, log_path)
        yield
    finally:
        process.terminate()
        try:
            process.wait(STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(STOP_TIMEOUT)


def transmit(*apdus: str, reconnect: bool = False) -> dict:
    """Send command APDUs to the card of the badge; return the result of pcsc_client.py."""
    arguments = ["transmit", *apdus]
    if reconnect:
        arguments.append("--reconnect")
    status, output = pcsc_client("--reader", READER_NAME, *arguments)
    assert status == 0, f"{output}\npcscd log:\n{pcscd_log.read_text() if pcscd_log else ''}"
    return output


def set_latency(dut, milliseconds: int) -> None:
    """Delay every operation of the token, through the shell command of the test image."""
    dut.write(f"token latency {milliseconds}\n".encode())
    dut.readlines_until(regex=LATENCY_SET.format(milliseconds), timeout=LOG_TIMEOUT)


def settle_led3(dut) -> None:
    """Leave the card unpowered and LED-3 off, with nothing in flight, then forget the log so far:
    a client connects and disconnects, and a pending write has the time to end."""
    transmit(SELECT_OPENPGP)
    time.sleep(SETTLE_TIME)
    dut.clear_buffer()


def led3_lines(dut) -> list[str]:
    """The lines of LED-3 in the log of the badge so far, without waiting."""
    return [line for line in dut.readlines() if re.search(f"{LED3_ON}|{LED3_OFF}", line)]


@contextlib.contextmanager
def held_session(*apdus: str):
    """A client that sends command APDUs, then holds the card: the session stays open. The block
    gets release(), which ends the hold: the client disconnects, which powers the card off, and
    release() returns its result. Leaving the block ends the client if it still runs."""
    process = subprocess.Popen(
        [TEST_PYTHON, str(PCSC_CLIENT), "--reader", READER_NAME, "transmit", *apdus, "--hold"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    def release() -> dict:
        stdout, stderr = process.communicate(input="\n", timeout=CLIENT_TIMEOUT)
        assert process.returncode == 0, f"{stdout}{stderr}"
        return json.loads(stdout)

    try:
        yield release
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-11", "FR-07")
def test_led3_shows_the_power_on_by_pcscd(pcscd, dut):
    """pcscd powers on the card when it finds the reader, to read its answer to reset, and
    powers it off after its grace period, as no client uses it: LED-3 turns on, then off. The
    first test of the module, so that the log holds every line of LED-3 since pcscd started."""
    dut.readlines_until(regex=LED3_ON, timeout=LOG_TIMEOUT)
    dut.readlines_until(regex=LED3_OFF, timeout=PCSCD_GRACE_TIMEOUT)


@pytest.mark.usb_powered
@pytest.mark.verifies("COM-04")
def test_pcscd_lists_the_reader_of_the_badge(pcscd):
    status, output = pcsc_client("readers")

    assert status == 0, output
    names = [reader for reader in output["readers"] if READER_NAME in reader]
    assert len(names) == 1, output
    # The interface string follows the name of the reader.
    assert "Tessera Token" in names[0]


@pytest.mark.usb_powered
@pytest.mark.verifies("COM-04", "SW-06")
def test_reader_has_the_card_of_the_token(pcscd):
    status, output = pcsc_client("--reader", READER_NAME, "status")

    assert status == 0, output
    assert output["present"], output
    assert output["atr"] == ANSWER_TO_RESET


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-06")
def test_command_apdus_are_answered_by_the_token(pcscd):
    output = transmit(SELECT_OPENPGP, GET_DATA)

    assert output["atr"] == ANSWER_TO_RESET
    assert output["t1"]
    assert [response["status"] for response in output["responses"]] == [SUCCESS, SUCCESS]
    assert output["responses"][0]["data"] == ""
    # The application related data of the factory state: 6E and its length 252, after 81.
    assert output["responses"][1]["data"].startswith(APPLICATION_RELATED_DATA_HEADER)
    assert len(bytes.fromhex(output["responses"][1]["data"])) == APPLICATION_RELATED_DATA_SIZE


@pytest.mark.usb_powered
def test_card_powered_again_answers(pcscd):
    output = transmit(SELECT_OPENPGP, SELECT_OPENPGP, reconnect=True)

    assert [response["status"] for response in output["responses"]] == [SUCCESS] * 2
    assert output["atr_after"] == ANSWER_TO_RESET


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-06")
def test_long_operation_keeps_pcscd_waiting(pcscd, dut):
    set_latency(dut, LONG_LATENCY_MS)
    try:
        output = transmit(SELECT_OPENPGP)
    finally:
        set_latency(dut, 0)

    response = output["responses"][0]
    assert response["status"] == SUCCESS
    assert response["seconds"] >= LONG_LATENCY_MEASURED


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-11", "FR-07")
def test_led3_is_on_while_a_client_holds_the_card(pcscd, dut):
    settle_led3(dut)

    with held_session(SELECT_OPENPGP) as release:
        dut.readlines_until(regex=LED3_ON, timeout=LOG_TIMEOUT)
        time.sleep(LED3_HOLD_TIME)
        assert led3_lines(dut) == [], "LED-3 turned off during the session"
        output = release()

    assert output["responses"][0]["status"] == SUCCESS
    # Nothing waits: LED-3 turns off with the power-off of the card.
    dut.readlines_until(regex=LED3_OFF, timeout=LED3_HOLD_TIME)


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-11")
def test_led3_waits_for_a_pending_write(pcscd, dut, management):
    settle_led3(dut)

    try:
        with held_session(SELECT_OPENPGP) as release:
            dut.readlines_until(regex=LED3_ON, timeout=LOG_TIMEOUT)
            # A parameter set during the session: written after the write delay.
            result = management("tessera", "parameter", "set", "inactivity_timeout_s", "600")
            assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"
            dut.readlines_until(regex=INACTIVITY_SET, timeout=LOG_TIMEOUT)
            release()

        # The session has ended: LED-3 stays on until the write.
        time.sleep(LED3_WAIT_CHECK_TIME)
        assert led3_lines(dut) == [], "LED-3 turned off before the write"
        dut.readlines_until(regex=LED3_OFF, timeout=SETTLE_TIME)
    finally:
        result = management("tessera", "parameter", "reset", "--yes")
        assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"


@pytest.mark.error_state
@pytest.mark.verifies("FW-07")
def test_reader_has_no_card_in_the_error_state(pcscd):
    status, output = pcsc_client("--reader", READER_NAME, "status")

    assert status == 0, output
    assert not output["present"], output

    status, output = pcsc_client("--reader", READER_NAME, "transmit", SELECT_OPENPGP)
    assert status == 1
    assert output == {"error": "no card"}


def apdu(header: str, data: bytes = b"", response: bool = False) -> str:
    """A short command APDU in hexadecimal: the header, then Lc and the data, then Le 00 for a
    command that answers data."""
    body = f"{len(data):02x}{data.hex()}" if data else ""
    return header + body + ("00" if response else "")


def statuses(output: dict) -> list[str]:
    """The status words of the responses of a transmission."""
    return [response["status"] for response in output["responses"]]


def answer_on_boot(dut, pending: str, answer, *apdus: str) -> dict:
    """Send command APDUs, one of which waits for the user: once the application asks for the
    confirmation, answer it on BOOT; return the result of pcsc_client.py."""
    process = subprocess.Popen(
        [TEST_PYTHON, str(PCSC_CLIENT), "--reader", READER_NAME, "transmit", *apdus],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        dut.readlines_until(regex=pending, timeout=LOG_TIMEOUT)
        answer(dut, "BOOT")
        stdout, stderr = process.communicate(timeout=CLIENT_TIMEOUT)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    assert process.returncode == 0, f"{stdout}{stderr}"
    return json.loads(stdout)


def public_key_of(response: dict) -> bytes:
    """The public key of the template 7F49 86 that GENERATE ASYMMETRIC KEY PAIR answers, each
    length in one byte for the keys of the tests."""
    data = bytes.fromhex(response["data"])
    assert data[:2] == bytes.fromhex("7f49") and data[3] == 0x86, response
    return data[5 : 5 + data[4]]


def check_signature(public_point: bytes, signature: str) -> None:
    """Verify the ECDSA signature r and s of DIGEST with a NIST P-256 public key: 04, X and Y."""
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_point)
    raw = bytes.fromhex(signature)
    assert len(raw) == 2 * P256_COORDINATE_SIZE
    encoded = encode_dss_signature(
        int.from_bytes(raw[:P256_COORDINATE_SIZE], "big"),
        int.from_bytes(raw[P256_COORDINATE_SIZE:], "big"),
    )
    key.verify(encoded, DIGEST, ec.ECDSA(Prehashed(hashes.SHA256())))


def cipher_data_object(point: bytes) -> bytes:
    """The cipher DO of PSO:DECIPHER: A6, 7F49, 86 and the public key of the host."""
    template = bytes([0x86, len(point)]) + point
    public_key = bytes.fromhex("7f49") + bytes([len(template)]) + template
    return bytes([0xA6, len(public_key)]) + public_key


def card_state(management) -> str:
    """The state of the card, as `smpmgr ... tessera token state` shows it."""
    result = management("tessera", "token", "state")
    assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"
    return result.stdout


def wait_for_card_state(management, text: str) -> None:
    """Wait until the state of the card shows the text."""
    deadline = time.monotonic() + STATE_TIMEOUT
    while text not in (state := card_state(management)):
        if time.monotonic() > deadline:
            pytest.fail(f"the card is not in the expected state: {state}")
        time.sleep(POLL_INTERVAL)


def factory_reset(dut) -> list[str]:
    """The factory reset of GnuPG (`factory-reset` in gpg --card-edit): PW1 and PW3 blocked with
    wrong PINs, TERMINATE DF confirmed with a short press of BOOT, ACTIVATE FILE. Returns the
    status words."""
    wrong_signature_pin = apdu(VERIFY_SIGNATURE_PIN, GNUPG_WRONG_PIN)
    wrong_admin_pin = apdu(VERIFY_ADMIN_PIN, GNUPG_WRONG_PIN)
    output = answer_on_boot(
        dut,
        TOKEN_RESET_PENDING,
        press,
        SELECT_OPENPGP,
        *[wrong_signature_pin] * (PIN_RETRIES + 1),
        *[wrong_admin_pin] * (PIN_RETRIES + 1),
        TERMINATE_DF,
        ACTIVATE_FILE,
    )
    return statuses(output)


@pytest.fixture(scope="module")
def operational_card(pcscd, management, dut):
    """The card with the PINs of the tests, set through the management interface and confirmed
    with a short press of BOOT; back to its factory state at the end of the module."""
    result = management(
        "tessera",
        "token",
        "setup",
        "--stdin",
        "--no-wait",
        standard_input=f"{USER_PIN.decode()}\n{ADMIN_PIN.decode()}\n",
    )
    assert result.returncode == 0, f"smpmgr failed: {result.stdout}{result.stderr}"
    dut.readlines_until(regex=SETUP_PENDING, timeout=LOG_TIMEOUT)
    press(dut, "BOOT")
    wait_for_card_state(management, STATE_OPERATIONAL)
    yield
    if STATE_FACTORY not in card_state(management):
        factory_reset(dut)


@pytest.mark.usb_powered
@pytest.mark.verifies("SW-06", "REG-08")
def test_first_pins_are_set_through_the_management_interface(operational_card, management):
    assert "last setup request: done" in card_state(management)

    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_SIGNATURE_PIN, USER_PIN),
        apdu(VERIFY_ADMIN_PIN, ADMIN_PIN),
        apdu(VERIFY_USER_PIN),
    )

    # PW1 for the other commands is not verified yet: 3 retries left.
    assert statuses(output) == [SUCCESS, SUCCESS, SUCCESS, f"63c{PIN_RETRIES}"]


@pytest.mark.usb_powered
@pytest.mark.verifies("FW-25")
def test_wrong_pin_is_read_from_the_security_log(
    operational_card, management, management_in_background, dut
):
    """A wrong user PIN is in the log with the retries left, after the setup of the PINs; the
    right PIN then gives the retries back, as the factory reset of the module expects."""
    with access_window(management, management_in_background, dut):
        before = read_log(management)
        wrong = occurrences(before, EVENT_PIN_WRONG, PIN_TOKEN_USER)
        refused = transmit(SELECT_OPENPGP, apdu(VERIFY_USER_PIN, WRONG_USER_PIN))
        after = read_log_until(
            management, lambda log: occurrences(log, EVENT_PIN_WRONG, PIN_TOKEN_USER) > wrong
        )
    right = transmit(SELECT_OPENPGP, apdu(VERIFY_USER_PIN, USER_PIN))
    output = transmit(SELECT_OPENPGP, apdu(VERIFY_USER_PIN))

    assert statuses(refused) == [SUCCESS, SECURITY_STATUS_NOT_SATISFIED]
    assert occurrences(before, EVENT_PIN_SETUP, OUTCOME_SUCCEEDED) >= 1
    assert occurrences(after, EVENT_PIN_WRONG, PIN_TOKEN_USER) == wrong + 1
    assert last_event(after, EVENT_PIN_WRONG, PIN_TOKEN_USER)["value"] == PIN_RETRIES - 1
    assert statuses(right) == [SUCCESS, SUCCESS]
    assert statuses(output) == [SUCCESS, f"63c{PIN_RETRIES}"], "the retries given back"


@pytest.mark.usb_powered
@pytest.mark.verifies("FR-04", "SW-06", "FR-13")
def test_signatures_are_verified_by_the_host(operational_card):
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_ADMIN_PIN, ADMIN_PIN),
        apdu(GENERATE, SIGNATURE_KEY, response=True),
        apdu(GENERATE, AUTHENTICATION_KEY, response=True),
        apdu(VERIFY_SIGNATURE_PIN, USER_PIN),
        apdu(SIGN, DIGEST, response=True),
        apdu(SIGN, DIGEST, response=True),
        apdu(VERIFY_USER_PIN, USER_PIN),
        apdu(AUTHENTICATE, DIGEST, response=True),
    )

    # PW1 for a signature lasts for one signature.
    assert statuses(output) == [SUCCESS] * 6 + [SECURITY_STATUS_NOT_SATISFIED] + [SUCCESS] * 2
    responses = output["responses"]
    check_signature(public_key_of(responses[2]), responses[5]["data"])
    check_signature(public_key_of(responses[3]), responses[8]["data"])


@pytest.mark.usb_powered
@pytest.mark.verifies("FR-04")
def test_shared_secrets_agree_with_the_host(operational_card):
    # NIST P-256: the x coordinate of the shared point.
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_ADMIN_PIN, ADMIN_PIN),
        apdu(GENERATE, DECRYPTION_KEY, response=True),
    )
    assert statuses(output) == [SUCCESS] * 3
    card_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), public_key_of(output["responses"][2])
    )
    host_key = ec.generate_private_key(ec.SECP256R1())
    host_point = host_key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_USER_PIN, USER_PIN),
        apdu(DECIPHER, cipher_data_object(host_point), response=True),
    )
    assert statuses(output) == [SUCCESS] * 3
    assert output["responses"][2]["data"] == host_key.exchange(ec.ECDH(), card_key).hex()

    # Curve25519: the secret of X25519.
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_ADMIN_PIN, ADMIN_PIN),
        apdu(PUT_DATA + ATTRIBUTES_DECRYPTION, CURVE25519_ATTRIBUTES),
        apdu(GENERATE, DECRYPTION_KEY, response=True),
    )
    assert statuses(output) == [SUCCESS] * 4
    card_x25519 = X25519PublicKey.from_public_bytes(public_key_of(output["responses"][3]))
    host_x25519 = X25519PrivateKey.generate()
    host_raw = host_x25519.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_USER_PIN, USER_PIN),
        apdu(DECIPHER, cipher_data_object(host_raw), response=True),
    )
    assert statuses(output) == [SUCCESS] * 3
    assert output["responses"][2]["data"] == host_x25519.exchange(card_x25519).hex()


@pytest.mark.usb_powered
@pytest.mark.verifies("FR-04")
def test_user_interaction_flag_waits_for_boot(operational_card, dut):
    output = transmit(
        SELECT_OPENPGP,
        apdu(VERIFY_ADMIN_PIN, ADMIN_PIN),
        apdu(PUT_DATA + USER_INTERACTION_SIGNATURE, USER_INTERACTION_ON),
        apdu(READ_PUBLIC_KEY, SIGNATURE_KEY, response=True),
    )
    assert statuses(output) == [SUCCESS] * 4
    public_point = public_key_of(output["responses"][3])
    signature = (
        SELECT_OPENPGP,
        apdu(VERIFY_SIGNATURE_PIN, USER_PIN),
        apdu(SIGN, DIGEST, response=True),
    )

    # A short press: the card signs.
    output = answer_on_boot(dut, USER_PRESENCE_PENDING, press, *signature)
    assert statuses(output) == [SUCCESS] * 3
    check_signature(public_point, output["responses"][2]["data"])

    # A multiple press rejects: nothing is signed.
    output = answer_on_boot(dut, USER_PRESENCE_PENDING, multiple_press, *signature)
    assert statuses(output) == [SUCCESS, SUCCESS, NOT_CONFIRMED]
    assert output["responses"][2]["data"] == ""


@pytest.mark.usb_powered
@pytest.mark.verifies("REG-08")
def test_factory_reset_as_gnupg_sends_it(operational_card, management, dut):
    blocked = [SECURITY_STATUS_NOT_SATISFIED] * PIN_RETRIES + [AUTHENTICATION_BLOCKED]

    assert factory_reset(dut) == [SUCCESS, *blocked, *blocked, SUCCESS, SUCCESS]

    assert STATE_FACTORY in card_state(management)
    output = transmit(SELECT_OPENPGP, apdu(VERIFY_USER_PIN, USER_PIN), GET_DATA)
    assert statuses(output) == [SUCCESS, CONDITIONS_NOT_SATISFIED, SUCCESS]
    assert len(bytes.fromhex(output["responses"][2]["data"])) == APPLICATION_RELATED_DATA_SIZE
