# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""The security key over USB/IP: CTAP 2.1 from two FIDO2 clients, as Linux sees the badge.

Scenario tessera.application.usbip.usb_powered (marker usb_powered): the application runs on USB
power with a paired and configured secure element (app/usbip_usb_powered.conf), and the tests
confirm each user presence with a short press of BOOT, through the `input report` shell command,
once the application logs the request. Two clients talk to the hidraw node of the security key,
and each verifies the attestations and the signatures itself:
- python-fido2, through scripts/fido2_client.py, run with the test venv (test-python);
- the command-line tools of libfido2, the library of OpenSSH: fido2-token, fido2-cred and
  fido2-assert.

The tests share the state of the badge and run in order: without a PIN first, then with a PIN.
A reset is allowed only within 10 s of the configuration of the interface, and over USB/IP the
interface is configured once, at start-up, by the host stack of the firmware: a new attach does
not configure it again. The tests check that the reset is refused after its window; the
integration tests of the service check the reset itself. The hidraw node needs read and write
access: root, as in CI, or the access that udev gives the user of the desktop session.
"""

import base64
import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from boot_button import press_boot

pytestmark = pytest.mark.usb_powered

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
FIDO2_CLIENT = REPOSITORY_ROOT / "scripts" / "fido2_client.py"
TEST_PYTHON = "test-python"
LIBFIDO2_TOOLS = ("fido2-token", "fido2-cred", "fido2-assert")
DEVICES = Path("/dev")
# The report descriptor of the security key starts with its usage page: FIDO Alliance (0xF1D0).
FIDO_USAGE_PAGE = bytes.fromhex("06d0f1")
HIDRAW_TIMEOUT = 10.0  # seconds
CLIENT_TIMEOUT = 60.0
LOG_TIMEOUT = 10.0

# Logged by the application when the security key asks for the user presence.
USER_PRESENCE_PENDING = r"application: Confirmation pending: user presence"

AAGUID = "3449f60f-17e0-4d2c-81f0-f5beff1b221f"
RELYING_PARTY = "tessera.example"
RESIDENT_RELYING_PARTY = "resident.tessera.example"
PIN = "4826"
WRONG_PIN = "1111"
PIN_RETRIES = 8
PIN_PROTOCOL_ONE = 1
CLIENT_DATA_HASH_SIZE = 32
USER_ID_SIZE = 16
SALT_SIZE = 32
# Exit status of fido2_client.py when the badge answers an error status.
CLIENT_CTAP_ERROR = 1
# Lines of the output of fido2-cred -M and of fido2-assert -G (libfido2 1.14).
REGISTRATION_FORMAT_LINE = 2
ASSERTION_HMAC_SECRET_LINE = -1


def unavailable(reason: str) -> None:
    """As for the other USB/IP prerequisites: a failure in CI, a skip elsewhere."""
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def base64_text(data: bytes) -> str:
    """Data in base64, as the libfido2 tools read and write binary values."""
    return base64.b64encode(data).decode()


def write_lines(path: Path, *lines: str) -> Path:
    """An input file of a libfido2 tool, one value per line."""
    path.write_text("".join(f"{line}\n" for line in lines))
    return path


class SecurityKeyClients:
    """The two FIDO2 clients on the hidraw node of the security key, with the presses of BOOT."""

    def __init__(self, dut, node: Path) -> None:
        self.dut = dut
        self.node = node

    def confirm(self, process: subprocess.Popen, presses: int) -> tuple[str, str]:
        """Press BOOT for each user presence that the application asks for; then wait for the
        end of the process and return its output."""
        try:
            for _ in range(presses):
                self.dut.readlines_until(regex=USER_PRESENCE_PENDING, timeout=LOG_TIMEOUT)
                press_boot(self.dut)
            return process.communicate(timeout=CLIENT_TIMEOUT)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()

    def python(
        self,
        *arguments: str,
        pin: str | None = None,
        presses: int = 0,
        pin_protocol: int | None = None,
    ) -> tuple[int, dict]:
        """Run fido2_client.py, the PIN on its standard input; return its exit status and its
        JSON output."""
        options = ["--device", str(self.node)]
        if pin_protocol is not None:
            options += ["--pin-protocol", str(pin_protocol)]
        process = subprocess.Popen(
            [TEST_PYTHON, str(FIDO2_CLIENT), *options, *arguments],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        # The PIN is read at once; communicate() closes the standard input.
        if pin is not None:
            process.stdin.write(f"{pin}\n")
            process.stdin.flush()
        stdout, stderr = self.confirm(process, presses)
        assert stdout, f"fido2_client.py printed nothing: {stderr}"
        return process.returncode, json.loads(stdout)

    def python_ok(self, *arguments: str, **options) -> dict:
        """Run fido2_client.py, which must succeed; return its JSON output."""
        status, output = self.python(*arguments, **options)
        assert status == 0, f"fido2_client.py {arguments[0]} failed: {output}"
        return output

    def python_error(self, *arguments: str, **options) -> str:
        """Run fido2_client.py, which must end with an error status of the badge; return its
        name."""
        status, output = self.python(*arguments, **options)
        assert status == CLIENT_CTAP_ERROR, f"fido2_client.py {arguments[0]}: {output}"
        return output["error"]

    def libfido2(self, tool: str, *arguments: str, presses: int = 0) -> str:
        """Run a libfido2 tool, which must succeed; return its standard output."""
        process = subprocess.Popen(
            [tool, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        stdout, stderr = self.confirm(process, presses)
        assert process.returncode == 0, f"{tool} failed: {stderr}"
        return stdout


def security_key_node(usb_device) -> Path:
    """The hidraw node of the security key, for example /dev/hidraw5: the interface whose report
    descriptor has the FIDO usage page. udev may give the access to the node after its creation:
    the access is awaited too."""
    usb_device.wait_for_drivers()
    deadline = time.monotonic() + HIDRAW_TIMEOUT
    path = None
    while True:
        for interface in usb_device.interfaces():
            for node in sorted(interface.glob("*/hidraw/hidraw*")):
                descriptor = (node / "device" / "report_descriptor").read_bytes()
                if descriptor.startswith(FIDO_USAGE_PAGE) and (DEVICES / node.name).exists():
                    path = DEVICES / node.name
        if path is not None and os.access(path, os.R_OK | os.W_OK):
            return path
        if time.monotonic() > deadline:
            if path is None:
                pytest.fail("no hidraw node for the security key")
            unavailable(f"no read and write access to {path}: run as root")
        time.sleep(0.1)


@pytest.fixture(scope="module")
def clients(usb_device, dut) -> SecurityKeyClients:
    """The FIDO2 clients on the security key of the attached device."""
    missing = [tool for tool in (TEST_PYTHON, *LIBFIDO2_TOOLS) if shutil.which(tool) is None]
    if missing:
        unavailable(f"not installed (development image): {', '.join(missing)}")
    return SecurityKeyClients(dut, security_key_node(usb_device))


@pytest.fixture(scope="module")
def credentials() -> dict[str, dict]:
    """The credentials registered by the tests, by name, for the next tests."""
    return {}


def register(
    clients: SecurityKeyClients,
    relying_party: str,
    user_name: str,
    *options: str,
    pin: str | None = None,
) -> dict:
    """MakeCredential with fido2_client.py, with one press of BOOT; return the registration."""
    arguments = [
        "register",
        "--relying-party",
        relying_party,
        "--user-id",
        os.urandom(USER_ID_SIZE).hex(),
        "--user-name",
        user_name,
        *options,
    ]
    if pin is not None:
        arguments.append("--pin")
    return clients.python_ok(*arguments, pin=pin, presses=1)


def authentication_arguments(
    relying_party: str,
    registrations: list[dict],
    *,
    allow_list: bool = True,
    pin: str | None = None,
    salts: tuple[bytes, ...] = (),
) -> list[str]:
    """The arguments of fido2_client.py authenticate: the public keys of the registrations, and
    their credentials as the allow list."""
    arguments = ["authenticate", "--relying-party", relying_party]
    for registration in registrations:
        arguments += ["--public-key", f"{registration['credential']}:{registration['public_key']}"]
        if allow_list:
            arguments += ["--credential", registration["credential"]]
    if pin is not None:
        arguments.append("--pin")
    for salt in salts:
        arguments += ["--hmac-salt", salt.hex()]
    return arguments


def authenticate(
    clients: SecurityKeyClients,
    relying_party: str,
    registrations: list[dict],
    *,
    allow_list: bool = True,
    pin: str | None = None,
    salts: tuple[bytes, ...] = (),
    pin_protocol: int | None = None,
) -> list[dict]:
    """GetAssertion with fido2_client.py, with one press of BOOT; return its assertions."""
    arguments = authentication_arguments(
        relying_party, registrations, allow_list=allow_list, pin=pin, salts=salts
    )
    output = clients.python_ok(*arguments, pin=pin, presses=1, pin_protocol=pin_protocol)
    return output["assertions"]


def libfido2_assertion(
    clients: SecurityKeyClients, tmp_path: Path, registration: dict, *salts: bytes
) -> list[str]:
    """fido2-assert -G with the credential of a python-fido2 registration, with one press of
    BOOT, and -V with its public key: return the lines of the verified assertion."""
    public_key = tmp_path / "public_key.pem"
    public_key.write_text(registration["public_key_pem"])
    hmac_secret = ["-h"] if salts else []
    assertion_input = write_lines(
        tmp_path / "assertion_input",
        base64_text(os.urandom(CLIENT_DATA_HASH_SIZE)),
        RELYING_PARTY,
        base64_text(bytes.fromhex(registration["credential"])),
        *(base64_text(salt) for salt in salts),
    )
    assertion = tmp_path / "assertion"
    clients.libfido2(
        "fido2-assert", "-G", "-p", *hmac_secret, "-i", str(assertion_input),
        "-o", str(assertion), str(clients.node), presses=1,
    )  # fmt: skip
    clients.libfido2(
        "fido2-assert", "-V", "-p", *hmac_secret, "-i", str(assertion), str(public_key), "es256"
    )
    return assertion.read_text().splitlines()


@pytest.mark.verifies("FR-14")
def test_both_clients_read_the_information(clients):
    info = clients.python_ok("info")

    assert "FIDO_2_1" in info["versions"]
    assert info["extensions"] == ["credProtect", "hmac-secret"]
    assert info["aaguid"] == AAGUID
    assert info["options"]["rk"] is True
    assert info["options"]["up"] is True
    assert info["options"]["clientPin"] is False, "a PIN before the tests set one"
    assert info["options"]["credMgmt"] is True
    assert sorted(info["pin_uv_protocols"]) == [1, 2]

    text = clients.libfido2("fido2-token", "-I", str(clients.node))
    assert "FIDO_2_1" in text
    assert "hmac-secret" in text
    assert AAGUID.replace("-", "") in text


@pytest.mark.verifies("FR-14")
def test_libfido2_tools_register_and_sign(clients, tmp_path):
    """fido2-cred makes a credential and verifies its self attestation; fido2-assert signs with
    it and verifies the signature with its public key."""
    registration_input = write_lines(
        tmp_path / "registration_input",
        base64_text(os.urandom(CLIENT_DATA_HASH_SIZE)),
        RELYING_PARTY,
        "libfido2",
        base64_text(os.urandom(USER_ID_SIZE)),
    )
    registration = tmp_path / "registration"
    credential = tmp_path / "credential"
    clients.libfido2(
        "fido2-cred", "-M", "-i", str(registration_input), "-o", str(registration),
        str(clients.node), "es256", presses=1,
    )  # fmt: skip
    assert registration.read_text().splitlines()[REGISTRATION_FORMAT_LINE] == "packed"
    clients.libfido2("fido2-cred", "-V", "-i", str(registration), "-o", str(credential), "es256")
    credential_id, *public_key = credential.read_text().splitlines()

    public_key_file = write_lines(tmp_path / "public_key.pem", *public_key)
    assertion_input = write_lines(
        tmp_path / "assertion_input",
        base64_text(os.urandom(CLIENT_DATA_HASH_SIZE)),
        RELYING_PARTY,
        credential_id,
    )
    assertion = tmp_path / "assertion"
    clients.libfido2(
        "fido2-assert", "-G", "-p", "-i", str(assertion_input), "-o", str(assertion),
        str(clients.node), presses=1,
    )  # fmt: skip
    clients.libfido2(
        "fido2-assert", "-V", "-p", "-i", str(assertion), str(public_key_file), "es256"
    )


@pytest.mark.verifies("FR-14")
def test_python_fido2_registers_and_signs(clients, credentials):
    registration = register(clients, RELYING_PARTY, "python-fido2")

    assert registration["format"] == "packed"
    assert registration["attestation"] == "SELF"
    assert registration["aaguid"] == AAGUID
    assert registration["user_present"] is True
    assert registration["user_verified"] is False
    assert registration["counter"] == 0
    [assertion] = authenticate(clients, RELYING_PARTY, [registration])
    assert assertion["credential"] == registration["credential"]
    assert assertion["user_present"] is True
    assert assertion["user_verified"] is False
    assert assertion["counter"] == 0
    credentials["plain"] = registration

    # The credential signs for its own relying party only: answered at once, without the user.
    arguments = authentication_arguments("other.example", [registration])
    assert clients.python_error(*arguments) == "NO_CREDENTIALS"


@pytest.mark.verifies("FR-14")
def test_hmac_secret_outputs_agree_between_the_clients(clients, credentials, tmp_path):
    """The output of a credential is stable per salt and the same from both clients; a second
    salt gives a second output."""
    registration = register(clients, RELYING_PARTY, "hmac-secret", "--hmac-secret")
    assert registration["extensions"] == {"hmac-secret": True}
    credentials["hmac_secret"] = registration
    salt = os.urandom(SALT_SIZE)
    second_salt = os.urandom(SALT_SIZE)

    [one_salt] = authenticate(clients, RELYING_PARTY, [registration], salts=(salt,))
    [two_salts] = authenticate(clients, RELYING_PARTY, [registration], salts=(salt, second_salt))
    output = bytes.fromhex(one_salt["hmac_secret"])
    outputs = bytes.fromhex(two_salts["hmac_secret"])
    assert len(output) == SALT_SIZE
    assert outputs[:SALT_SIZE] == output
    assert outputs[SALT_SIZE:] != output

    lines = libfido2_assertion(clients, tmp_path, registration, salt)
    assert base64.b64decode(lines[ASSERTION_HMAC_SECRET_LINE]) == output
    credentials["hmac_secret_salt"] = {"salt": salt, "output": output}


@pytest.mark.verifies("FR-14")
def test_libfido2_verifies_a_python_fido2_credential(clients, credentials, tmp_path):
    libfido2_assertion(clients, tmp_path, credentials["plain"])


@pytest.mark.verifies("FR-14")
def test_pin_verifies_the_user(clients, credentials):
    assert clients.python_ok("set-pin", pin=PIN)["retries"] == PIN_RETRIES
    assert clients.python_ok("info")["options"]["clientPin"] is True

    registration = register(clients, RELYING_PARTY, "verified", pin=PIN)
    assert registration["user_verified"] is True
    [assertion] = authenticate(clients, RELYING_PARTY, [registration], pin=PIN)
    assert assertion["user_verified"] is True
    [assertion] = authenticate(
        clients, RELYING_PARTY, [registration], pin=PIN, pin_protocol=PIN_PROTOCOL_ONE
    )
    assert assertion["user_verified"] is True

    # Without the PIN, a credential that is not discoverable still needs no user verification
    # (makeCredUvNotRqd), and the assertion of a credential neither.
    [assertion] = authenticate(clients, RELYING_PARTY, [credentials["plain"]])
    assert assertion["user_verified"] is False

    # A wrong PIN is refused before the user presence.
    arguments = authentication_arguments(RELYING_PARTY, [registration], pin=WRONG_PIN)
    assert clients.python_error(*arguments, pin=WRONG_PIN) == "PIN_INVALID"


@pytest.mark.verifies("FR-14")
def test_discoverable_credentials_sign_without_an_allow_list(clients, credentials):
    """Two users of a relying party: the latest signs first, and the names come only with the
    user verified."""
    arguments = ["register", "--relying-party", RESIDENT_RELYING_PARTY, "--resident"]
    error = clients.python_error(*arguments, "--user-id", "01", "--user-name", "no PIN")
    assert error == "PUAT_REQUIRED", "a discoverable credential without the PIN"
    first = register(clients, RESIDENT_RELYING_PARTY, "first user", "--resident", pin=PIN)
    second = register(clients, RESIDENT_RELYING_PARTY, "second user", "--resident", pin=PIN)
    credentials["first_resident"] = first
    credentials["second_resident"] = second

    assertions = authenticate(
        clients, RESIDENT_RELYING_PARTY, [first, second], allow_list=False, pin=PIN
    )
    assert [assertion["credential"] for assertion in assertions] == [
        second["credential"],
        first["credential"],
    ]
    assert assertions[0]["number_of_credentials"] == 2
    assert [assertion["user"]["name"] for assertion in assertions] == ["second user", "first user"]

    assertions = authenticate(clients, RESIDENT_RELYING_PARTY, [first, second], allow_list=False)
    assert all(assertion["user_verified"] is False for assertion in assertions)
    assert all("name" not in assertion["user"] for assertion in assertions)


@pytest.mark.verifies("FR-14")
def test_credential_management_lists_and_deletes(clients, credentials):
    first = credentials["first_resident"]
    second = credentials["second_resident"]
    listed = clients.python_ok("credentials", pin=PIN)
    assert listed["existing"] == 2
    [relying_party] = listed["relying_parties"]
    assert relying_party["id"] == RESIDENT_RELYING_PARTY
    assert sorted(entry["credential"] for entry in relying_party["credentials"]) == sorted(
        [first["credential"], second["credential"]]
    )

    listed = clients.python_ok("credentials", "--delete", second["credential"], pin=PIN)
    assert listed["existing"] == 1
    assert listed["remaining"] > 0
    [relying_party] = listed["relying_parties"]
    assert [entry["credential"] for entry in relying_party["credentials"]] == [first["credential"]]

    [assertion] = authenticate(
        clients, RESIDENT_RELYING_PARTY, [first, second], allow_list=False, pin=PIN
    )
    assert assertion["credential"] == first["credential"]
    arguments = authentication_arguments(RESIDENT_RELYING_PARTY, [second])
    assert clients.python_error(*arguments) == "NO_CREDENTIALS", "a deleted credential signed"


@pytest.mark.verifies("FR-14")
def test_hmac_secret_depends_on_the_user_verification(clients, credentials):
    registration = credentials["hmac_secret"]
    salt = credentials["hmac_secret_salt"]["salt"]

    [verified] = authenticate(clients, RELYING_PARTY, [registration], pin=PIN, salts=(salt,))
    [again] = authenticate(clients, RELYING_PARTY, [registration], pin=PIN, salts=(salt,))
    [unverified] = authenticate(clients, RELYING_PARTY, [registration], salts=(salt,))

    assert verified["hmac_secret"] == again["hmac_secret"]
    assert bytes.fromhex(verified["hmac_secret"]) != credentials["hmac_secret_salt"]["output"]
    assert bytes.fromhex(unverified["hmac_secret"]) == credentials["hmac_secret_salt"]["output"]


@pytest.mark.verifies("FR-14")
def test_reset_is_refused_after_its_window(clients, credentials):
    """Long after the configuration of the interface, a reset is refused at once, without the
    user, and erases nothing."""
    assert clients.python_error("reset") == "NOT_ALLOWED"

    assert clients.python_ok("info")["options"]["clientPin"] is True
    [assertion] = authenticate(clients, RELYING_PARTY, [credentials["plain"]])
    assert assertion["credential"] == credentials["plain"]["credential"]
