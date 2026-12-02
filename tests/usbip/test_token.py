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
"""

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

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
# Logged by the shell command of the token when it sets a latency.
LATENCY_SET = "Token latency {} ms"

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
    assert response["seconds"] >= LONG_LATENCY_MS / 1000


@pytest.mark.error_state
@pytest.mark.verifies("FW-07")
def test_reader_has_no_card_in_the_error_state(pcscd):
    status, output = pcsc_client("--reader", READER_NAME, "status")

    assert status == 0, output
    assert not output["present"], output

    status, output = pcsc_client("--reader", READER_NAME, "transmit", SELECT_OPENPGP)
    assert status == 1
    assert output == {"error": "no card"}
