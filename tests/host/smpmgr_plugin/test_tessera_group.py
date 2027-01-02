# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/smpmgr/tessera_group.py, the smpmgr plugin of the badge command groups.

The group and command IDs and the error codes are those of the firmware
(lib/transport/usb/usb_transport_management.h).
"""

import asyncio
import struct

import cbor2
import pytest
import typer

SMP_HEADER = struct.Struct(">BBHHBB")  # operation and version, flags, length, group, sequence, id
SMP_OPERATION_READ = 0
SMP_OPERATION_WRITE = 2
SMP_OPERATION_MASK = 0x07
SMP_VERSION_2 = 1 << 3


def header(request) -> tuple[int, int, int, int]:
    """Operation, version bits, group and command of an encoded request."""
    operation, _, _, group, _, command = SMP_HEADER.unpack(request.BYTES[: SMP_HEADER.size])
    return (
        operation & SMP_OPERATION_MASK,
        operation & ~SMP_OPERATION_MASK,
        group,
        command,
    )


def test_bootloader_request_is_a_write_of_the_system_group(tessera_group):
    assert header(tessera_group.BootloaderWrite()) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 100, 0)


def test_vcard_read_is_a_read_of_the_vcard_group(tessera_group):
    assert header(tessera_group.VCardRead()) == (SMP_OPERATION_READ, SMP_VERSION_2, 101, 0)


def test_vcard_write_carries_the_vcard_as_bytes(tessera_group):
    request = tessera_group.VCardWrite(vcard=b"BEGIN:VCARD")

    assert header(request) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 101, 0)
    # CBOR map {"vcard": h'BEGIN:VCARD'}.
    assert request.BYTES[SMP_HEADER.size :] == b"\xa1\x65vcard\x4bBEGIN:VCARD"


def test_group_error_is_described_by_its_name(tessera_group):
    # Response header (write response, version 2, group 101) and {"err": {"group": 101, "rc": 2}}.
    payload = b"\xa1\x63err\xa2\x65group\x18\x65\x62rc\x02"
    response_header = SMP_HEADER.pack(3 | SMP_VERSION_2, 0, len(payload), 101, 0, 0)

    response = tessera_group.VCardErrorV2.loads(response_header + payload)

    assert tessera_group.describe_error(response) == "group 101 error TOO_LARGE"


def test_error_codes_match_the_firmware(tessera_group):
    assert [error.value for error in tessera_group.VCardGroupError] == list(range(8))
    assert [error.value for error in tessera_group.SystemGroupError] == [0, 1, 2]
    assert [status.value for status in tessera_group.UploadWindowStatus] == list(range(7))
    assert [error.value for error in tessera_group.PasswordGroupError] == list(range(14))
    assert [error.value for error in tessera_group.TokenGroupError] == list(range(9))
    assert [status.value for status in tessera_group.TokenSetupStatus] == list(range(8))
    assert [error.value for error in tessera_group.FaultGroupError] == [0]
    assert [kind.value for kind in tessera_group.FaultKind] == list(range(6))
    assert [error.value for error in tessera_group.VersionGroupError] == [0]
    assert [error.value for error in tessera_group.ParameterGroupError] == list(range(6))
    assert [status.value for status in tessera_group.AccessWindowStatus] == list(range(7))
    assert [status.value for status in tessera_group.UserDataEraseStatus] == list(range(7))
    assert [step.value for step in tessera_group.UserDataEraseStep] == list(range(6))
    assert len(tessera_group.USER_DATA_ERASE_PARTS) == 8
    assert [error.value for error in tessera_group.SecurityLogGroupError] == list(range(4))
    assert [kind.value for kind in tessera_group.SecurityLogEventType] == list(range(1, 20))


def test_plugin_is_an_smpmgr_command_group(tessera_group):
    assert isinstance(tessera_group.app, typer.Typer)
    assert tessera_group.app.info.name == "tessera"


def payload(request) -> dict:
    """CBOR map of an encoded request."""
    return cbor2.loads(request.BYTES[SMP_HEADER.size :])


def response_bytes(operation: int, group: int, command: int, body: dict) -> bytes:
    """An encoded SMP version 2 response."""
    encoded = cbor2.dumps(body)
    return SMP_HEADER.pack(operation | SMP_VERSION_2, 0, len(encoded), group, 0, command) + encoded


@pytest.mark.verifies("FR-15")
def test_password_slots_is_a_read_of_the_password_group(tessera_group):
    request = tessera_group.PasswordSlotsRead()

    assert header(request) == (SMP_OPERATION_READ, SMP_VERSION_2, 102, 0)
    assert payload(request) == {}


@pytest.mark.verifies("FR-15")
def test_password_slots_response_gives_the_settings_of_each_slot(tessera_group):
    slots = [
        {"stored": False, "layout": 0, "omitted": 0, "enter": False},
        {"stored": True, "layout": 1, "omitted": 2, "enter": True},
        {"stored": False, "layout": 0, "omitted": 0, "enter": False},
        {"stored": True, "layout": 0, "omitted": 0, "enter": False},
    ]

    response = tessera_group.PasswordSlotsReadResponse.loads(
        response_bytes(1, 102, 0, {"slots": slots})
    )

    assert [slot.stored for slot in response.slots] == [False, True, False, True]
    assert response.slots[1].layout == tessera_group.LAYOUTS["en-US"]
    assert response.slots[1].omitted == 2
    assert response.slots[1].enter
    assert tessera_group.layout_name(response.slots[3].layout) == "es-ES"


def test_password_slot_refuses_any_other_member(tessera_group):
    """A slot of the response holds its settings only: a password member is not accepted."""
    slots = [{"stored": True, "layout": 0, "omitted": 0, "enter": False, "password": "x"}]

    with pytest.raises(ValueError):
        tessera_group.PasswordSlotsReadResponse.loads(response_bytes(1, 102, 0, {"slots": slots}))


@pytest.mark.verifies("FR-15")
def test_password_write_carries_the_password_as_text_with_its_settings(tessera_group):
    request = tessera_group.PasswordWrite(
        slot=2, password="Contraseña-1", layout=0, omitted=3, enter=True
    )

    assert header(request) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 102, 1)
    assert payload(request) == {
        "slot": 2,
        "password": "Contraseña-1",
        "layout": 0,
        "omitted": 3,
        "enter": True,
    }


def test_password_clear_requests(tessera_group):
    clear = tessera_group.PasswordClear(slot=1)
    clear_all = tessera_group.PasswordClearAll()

    assert header(clear) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 102, 2)
    assert payload(clear) == {"slot": 1}
    assert header(clear_all) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 102, 3)
    assert payload(clear_all) == {}


def test_password_error_gives_the_refused_character(tessera_group):
    body = {"err": {"group": 102, "rc": 7}, "position": 2}

    response = tessera_group.PasswordErrorV2.loads(response_bytes(3, 102, 1, body))

    assert response.position == 2
    assert tessera_group.describe_error(response) == (
        "group 102 error CHARACTER_NOT_TYPED at character 3"
    )


def test_password_error_without_a_position(tessera_group):
    body = {"err": {"group": 102, "rc": 11}}

    response = tessera_group.PasswordErrorV2.loads(response_bytes(3, 102, 1, body))

    assert response.position is None
    assert tessera_group.describe_error(response) == "group 102 error NOT_PAIRED"


def test_password_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.password_app.registered_commands}

    assert names == {"list", "write", "clear", "clear-all"}


@pytest.mark.verifies("FW-15")
def test_upload_window_request_and_read_are_command_1_of_the_system_group(tessera_group):
    write = tessera_group.UploadWindowWrite()
    read = tessera_group.UploadWindowRead()

    assert header(write) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 100, 1)
    assert payload(write) == {}
    assert header(read) == (SMP_OPERATION_READ, SMP_VERSION_2, 100, 1)
    assert payload(read) == {}


@pytest.mark.verifies("FW-15")
def test_upload_window_read_gives_the_window_and_the_request_status(tessera_group):
    response = tessera_group.UploadWindowReadResponse.loads(
        response_bytes(1, 100, 1, {"open": True, "request": 2})
    )

    assert response.open
    assert response.request == tessera_group.UploadWindowStatus.CONFIRMED
    assert tessera_group.describe_upload_window(response) == (
        "Upload window open, last request: confirmed"
    )


def test_upload_window_status_of_a_timed_out_request(tessera_group):
    response = tessera_group.UploadWindowReadResponse.loads(
        response_bytes(1, 100, 1, {"open": False, "request": 4})
    )

    assert tessera_group.describe_upload_window(response) == (
        "Upload window closed, last request: timed out"
    )


def test_upload_window_status_of_a_request_made_while_another_was_pending(tessera_group):
    response = tessera_group.UploadWindowReadResponse.loads(
        response_bytes(1, 100, 1, {"open": False, "request": 6})
    )

    assert tessera_group.describe_upload_window(response) == (
        "Upload window closed, last request: busy"
    )


def test_busy_upload_window_request_is_described(tessera_group):
    payload_bytes = cbor2.dumps({"err": {"group": 100, "rc": 2}})
    response_header = SMP_HEADER.pack(3 | SMP_VERSION_2, 0, len(payload_bytes), 100, 0, 1)

    response = tessera_group.SystemErrorV2.loads(response_header + payload_bytes)

    assert tessera_group.describe_error(response) == "group 100 error BUSY"


def test_upload_window_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.upload_window_app.registered_commands}

    assert names == {"open", "status"}


def test_token_state_is_a_read_of_the_token_group(tessera_group):
    assert header(tessera_group.TokenStateRead()) == (SMP_OPERATION_READ, SMP_VERSION_2, 103, 0)


@pytest.mark.verifies("REG-08")
def test_token_setup_carries_the_pins_as_text(tessera_group):
    request = tessera_group.TokenSetupWrite(pw1="123456", pw3="12345678")

    assert header(request) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 103, 1)
    # Without a resetting code, "rc" is left out.
    assert payload(request) == {"pw1": "123456", "pw3": "12345678"}

    request = tessera_group.TokenSetupWrite(pw1="123456", pw3="12345678", rc="87654321")
    assert payload(request) == {"pw1": "123456", "pw3": "12345678", "rc": "87654321"}


@pytest.mark.verifies("REG-08")
def test_token_state_gives_the_factory_state_and_the_request(tessera_group):
    response = tessera_group.TokenStateReadResponse.loads(
        response_bytes(1, 103, 0, {"factory": True, "request": 3})
    )

    assert response.factory
    assert tessera_group.describe_token_state(response) == (
        "OpenPGP card: factory state, no PIN, last setup request: rejected"
    )

    response = tessera_group.TokenStateReadResponse.loads(
        response_bytes(1, 103, 0, {"factory": False, "request": 2})
    )
    assert tessera_group.describe_token_state(response) == (
        "OpenPGP card: PINs set, last setup request: done"
    )


def test_token_error_names_the_pin(tessera_group):
    body = {"err": {"group": 103, "rc": 7}, "pin": "pw3"}

    response = tessera_group.TokenErrorV2.loads(response_bytes(3, 103, 1, body))

    assert response.pin == "pw3"
    assert tessera_group.describe_error(response) == "group 103 error INVALID_PIN for pw3"

    body = {"err": {"group": 103, "rc": 6}}
    response = tessera_group.TokenErrorV2.loads(response_bytes(3, 103, 1, body))
    assert tessera_group.describe_error(response) == "group 103 error NOT_FACTORY"


@pytest.mark.verifies("REG-08")
def test_token_pins_are_checked_before_they_are_sent(tessera_group):
    assert tessera_group.check_token_pins({"pw1": "123456", "pw3": "12345678"}) is None
    assert tessera_group.check_token_pins({"pw1": "12345", "pw3": "12345678"}) == "pw1"
    assert tessera_group.check_token_pins({"pw1": "123456", "pw3": "1234567"}) == "pw3"
    assert (
        tessera_group.check_token_pins({"pw1": "123456", "pw3": "12345678", "rc": "1234567"})
        == "rc"
    )
    assert tessera_group.check_token_pins({"pw1": "a" * 128, "pw3": "12345678"}) == "pw1"
    # Bytes of UTF-8, not characters: three characters of two bytes are six bytes.
    assert tessera_group.check_token_pins({"pw1": "ñññ", "pw3": "12345678"}) is None


def test_token_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.token_app.registered_commands}

    assert names == {"state", "setup"}


def test_fault_report_and_stacks_are_reads_of_the_fault_group(tessera_group):
    assert header(tessera_group.FaultReportRead()) == (SMP_OPERATION_READ, SMP_VERSION_2, 104, 0)
    assert header(tessera_group.FaultStacksRead()) == (SMP_OPERATION_READ, SMP_VERSION_2, 104, 1)


FAULT_REPORT_WITHOUT_A_FAULT = {
    "reset": 0x08,
    "boot": 1,
    "faulted": False,
    "unattributable": 0,
    "counters": [],
}

FATAL_ERROR_REPORT = {
    "kind": 1,
    "module": 300,
    "name": "usb_transport",
    "reason": 3,
    "elapsed": 0,
    "pc": 0x31234,
    "lr": 0x35679,
    "xpsr": 0x21000000,
    "uptime": 1500,
    "version": "1.2.3+4",
    "size": 214492,
}


@pytest.mark.verifies("FW-23")
def test_fault_report_without_a_fault_gives_the_reset_reason(tessera_group):
    response = tessera_group.FaultReportReadResponse.loads(
        response_bytes(1, 104, 0, FAULT_REPORT_WITHOUT_A_FAULT)
    )

    assert response.report is None
    assert tessera_group.describe_fault_report(response) == [
        "Reset reason: power-on, start-up 1",
        "Last fault: none",
        "Faults in consecutive unstable boots: unattributable: 0",
    ]


@pytest.mark.verifies("FW-05", "FW-23")
def test_fault_report_describes_a_fatal_error_and_the_counters(tessera_group):
    body = dict(
        FAULT_REPORT_WITHOUT_A_FAULT,
        reset=0x02,
        boot=2,
        faulted=True,
        counters=[{"module": 300, "name": "usb_transport", "faults": 1}],
        report=FATAL_ERROR_REPORT,
    )

    response = tessera_group.FaultReportReadResponse.loads(response_bytes(1, 104, 0, body))

    assert tessera_group.describe_fault_report(response) == [
        "Reset reason: software, start-up 2",
        "Last fault: fatal error, module usb_transport (300), reason 3 (kernel oops), "
        "pc 0x00031234, lr 0x00035679, xpsr 0x21000000, 1500 ms after the start-up, "
        "image 1.2.3+4 (214492 bytes)",
        "The last fault caused this reset",
        "Faults in consecutive unstable boots: usb_transport: 1, unattributable: 0",
    ]


def test_fault_report_describes_supervision_and_watchdog_faults(tessera_group):
    supervision = dict(FATAL_ERROR_REPORT, kind=2, name=None, module=4242, elapsed=3100)
    del supervision["name"]
    watchdog = dict(FATAL_ERROR_REPORT, kind=4, uptime=0)
    del watchdog["module"]
    del watchdog["name"]

    assert tessera_group.describe_fault(tessera_group.FaultReport(**supervision)) == (
        "job too long, module 4242, not in this image, after 3100 ms, 1500 ms after the "
        "start-up, image 1.2.3+4 (214492 bytes)"
    )
    assert tessera_group.describe_fault(tessera_group.FaultReport(**watchdog)) == (
        "watchdog expiry, no module (unattributable), image 1.2.3+4 (214492 bytes)"
    )
    assert tessera_group.describe_reset(0x10) == "watchdog"
    assert tessera_group.describe_reset(0x11 | 0x10000) == "pin, watchdog, 0x10000"


def test_fault_report_refuses_any_other_member(tessera_group):
    """The report holds no data register: a member that the firmware does not send is refused."""
    body = dict(FAULT_REPORT_WITHOUT_A_FAULT, report=dict(FATAL_ERROR_REPORT, r0=0x1234))

    with pytest.raises(ValueError):
        tessera_group.FaultReportReadResponse.loads(response_bytes(1, 104, 0, body))


@pytest.mark.verifies("FW-21")
def test_stacks_are_described_once_measured(tessera_group):
    stacks = [
        {"module": 300, "name": "usb_transport", "size": 2048, "unused": 1200, "low": False},
        {"module": 0xFFFFFFFF, "name": "supervisor", "size": 1536, "unused": 200, "low": True},
    ]

    response = tessera_group.FaultStacksReadResponse.loads(
        response_bytes(1, 104, 1, {"stacks": stacks})
    )
    assert tessera_group.describe_stacks(response.stacks) == [
        "usb_transport: 848 of 2048 bytes used, 1200 unused",
        "supervisor: 1336 of 1536 bytes used, 200 unused (low)",
    ]

    response = tessera_group.FaultStacksReadResponse.loads(
        response_bytes(1, 104, 1, {"stacks": []})
    )
    assert tessera_group.describe_stacks(response.stacks) == [
        "Stacks not measured yet: the boot is not stable"
    ]


def stacks_page(tessera_group, names, **position):
    """A page of stacks as the badge answers it, with the given "next" and "count"."""
    stacks = [
        {"module": 300, "name": name, "size": 2048, "unused": 1200, "low": False} for name in names
    ]
    return tessera_group.FaultStacksReadResponse.loads(
        response_bytes(1, 104, 1, {"stacks": stacks, **position})
    )


@pytest.mark.verifies("FW-21")
def test_read_of_the_stacks_follows_the_pages(tessera_group):
    pages = {
        None: stacks_page(tessera_group, ["application", "power"], next=2, count=3),
        2: stacks_page(tessera_group, ["supervisor"], next=3, count=3),
    }
    requests = []

    async def exchange(request):
        requests.append(request.first)
        return pages[request.first]

    stacks = asyncio.run(tessera_group.read_stacks(exchange))

    assert requests == [None, 2]
    assert [stack.name for stack in stacks] == ["application", "power", "supervisor"]


@pytest.mark.parametrize(
    ("names", "position"), [([], {"next": 0, "count": 0}), (["application"], {})]
)
def test_read_of_the_stacks_asks_once(tessera_group, names, position):
    """Before the boot is stable, and with a firmware that does not page its answer."""
    requests = []

    async def exchange(request):
        requests.append(request.first)
        return stacks_page(tessera_group, names, **position)

    stacks = asyncio.run(tessera_group.read_stacks(exchange))

    assert requests == [None]
    assert [stack.name for stack in stacks] == names


def test_fault_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.fault_app.registered_commands}

    assert names == {"report", "stacks"}


APPLICATION_VERSION = {
    "image": 0,
    "version": "0.1.0",
    "counter": 0x00010000,
    "date": 1797707024,
    "commit": 0x1DC48002,
    "branch": "master",
    "flags": 0x0001,
    "keys": 1,
    "hardware": 0,
}

MCUBOOT_S1_VERSION = {
    "image": 2,
    "version": "0.1.1",
    "counter": 2,
    "date": 1798192800,
    "commit": 0x8886381E,
    "branch": "",
    "flags": 0x0002,
    "keys": 2,
    "hardware": 0,
}


def test_version_is_a_read_of_the_version_group(tessera_group):
    request = tessera_group.VersionRead()

    assert header(request) == (SMP_OPERATION_READ, SMP_VERSION_2, 105, 0)
    assert payload(request) == {}


@pytest.mark.verifies("MU-04")
def test_version_of_an_image_without_bootloader(tessera_group):
    response = tessera_group.VersionReadResponse.loads(
        response_bytes(1, 105, 0, {"application": APPLICATION_VERSION, "hardware": 0})
    )

    assert tessera_group.describe_version(response) == [
        "Firmware: application 0.1.0, commit 1dc48002 of 2026-12-19, branch master, debug, "
        "changes not committed, development keys, hardware revision 0",
        "Hardware revision: 0",
        "Bootloader: none",
    ]


@pytest.mark.verifies("MU-04")
def test_version_gives_the_bootloader_that_runs_and_the_variant_to_send(tessera_group):
    body = {
        "application": APPLICATION_VERSION,
        "hardware": 1,
        "bootloader": {
            "slot": 1,
            "valid": [True, True],
            "versions": [1, 2],
            "image": MCUBOOT_S1_VERSION,
        },
    }

    response = tessera_group.VersionReadResponse.loads(response_bytes(1, 105, 0, body))

    assert tessera_group.describe_version(response)[1:] == [
        "Hardware revision: 1",
        "Bootloader slots: S0 version 1, S1 version 2; S1 runs",
        "Bootloader: MCUboot S1 version 2, built with 0.1.1, commit 8886381e of 2026-12-25, "
        "branch none, release, no changes, production keys, hardware revision 0",
        "An MCUboot update is the variant for S0, the slot that does not run",
    ]


def test_version_without_a_valid_bootloader(tessera_group):
    body = {
        "application": APPLICATION_VERSION,
        "bootloader": {"slot": 255, "valid": [False, False], "versions": [3, 0]},
    }

    response = tessera_group.VersionReadResponse.loads(response_bytes(1, 105, 0, body))

    assert tessera_group.describe_version(response)[1:] == [
        "Hardware revision: not read yet",
        "Bootloader slots: S0 version 3, invalidated, S1 empty; none runs",
    ]


def test_version_of_a_bootloader_without_version_information(tessera_group):
    body = {
        "application": dict(APPLICATION_VERSION, flags=0x0004, commit=0, date=0, branch=""),
        "bootloader": {"slot": 0, "valid": [True, False], "versions": [1, 0]},
    }

    response = tessera_group.VersionReadResponse.loads(response_bytes(1, 105, 0, body))
    lines = tessera_group.describe_version(response)

    assert lines[0] == (
        "Firmware: application 0.1.0, no commit, branch none, debug, no changes, "
        "development keys, hardware revision 0"
    )
    assert lines[3] == "Bootloader: no version information"
    assert lines[4] == "An MCUboot update is the variant for S1, the slot that does not run"


def test_version_image_refuses_any_other_member(tessera_group):
    body = {"application": dict(APPLICATION_VERSION, extra=1)}

    with pytest.raises(ValueError):
        tessera_group.VersionReadResponse.loads(response_bytes(1, 105, 0, body))


def test_version_command_is_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.app.registered_commands}

    assert "version" in names


PARAMETERS = [
    {
        "name": "faults_before_quarantine",
        "value": 3,
        "default": 3,
        "minimum": 2,
        "maximum": 10,
        "stored": False,
    },
    {
        "name": "stable_boot_time_s",
        "value": 120,
        "default": 60,
        "minimum": 10,
        "maximum": 600,
        "stored": True,
    },
]


@pytest.mark.verifies("FW-12")
def test_parameters_is_a_read_of_the_parameter_group(tessera_group):
    request = tessera_group.ParametersRead()

    assert header(request) == (SMP_OPERATION_READ, SMP_VERSION_2, 106, 0)
    assert payload(request) == {}


@pytest.mark.verifies("FW-12")
def test_parameters_response_gives_value_default_and_range(tessera_group):
    response = tessera_group.ParametersReadResponse.loads(
        response_bytes(1, 106, 0, {"parameters": PARAMETERS})
    )

    assert [parameter.name for parameter in response.parameters] == [
        "faults_before_quarantine",
        "stable_boot_time_s",
    ]
    assert [tessera_group.describe_parameter(parameter) for parameter in response.parameters] == [
        "faults_before_quarantine: 3 (default), default 3, range 2 to 10",
        "stable_boot_time_s: 120 (set on the badge), default 60, range 10 to 600",
    ]


def test_parameter_refuses_any_other_member(tessera_group):
    parameters = [dict(PARAMETERS[0], unit="s")]

    with pytest.raises(ValueError):
        tessera_group.ParametersReadResponse.loads(
            response_bytes(1, 106, 0, {"parameters": parameters})
        )


@pytest.mark.verifies("FW-12")
def test_parameter_set_carries_the_name_and_the_value(tessera_group):
    request = tessera_group.ParameterSet(name="stable_boot_time_s", value=120)

    assert header(request) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 106, 1)
    assert payload(request) == {"name": "stable_boot_time_s", "value": 120}


def test_parameter_reset_of_one_parameter_or_of_every_one(tessera_group):
    one = tessera_group.ParameterReset(name="quiesce_timeout_ms")
    every = tessera_group.ParameterReset()

    assert header(one) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 106, 2)
    assert payload(one) == {"name": "quiesce_timeout_ms"}
    assert header(every) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 106, 2)
    assert payload(every) == {}


@pytest.mark.verifies("FW-12")
def test_value_out_of_range_is_described_with_the_range(tessera_group):
    body = {"err": {"group": 106, "rc": 3}, "minimum": 2, "maximum": 10}

    response = tessera_group.ParameterErrorV2.loads(response_bytes(3, 106, 1, body))

    assert tessera_group.describe_error(response) == (
        "group 106 error OUT_OF_RANGE: the range is 2 to 10"
    )


def test_unknown_parameter_is_described(tessera_group):
    body = {"err": {"group": 106, "rc": 2}}

    response = tessera_group.ParameterErrorV2.loads(response_bytes(3, 106, 1, body))

    assert tessera_group.describe_error(response) == "group 106 error NO_SUCH_PARAMETER"


def test_parameter_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.parameter_app.registered_commands}

    assert names == {"list", "set", "reset"}


@pytest.mark.verifies("FW-25")
def test_access_window_commands_are_commands_2_and_3_of_the_system_group(tessera_group):
    write = tessera_group.AccessWindowWrite()
    read = tessera_group.AccessWindowRead()
    close = tessera_group.AccessWindowClose()

    assert header(write) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 100, 2)
    assert payload(write) == {}
    assert header(read) == (SMP_OPERATION_READ, SMP_VERSION_2, 100, 2)
    assert payload(read) == {}
    assert header(close) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 100, 3)
    assert payload(close) == {}


@pytest.mark.verifies("FW-25")
def test_access_window_read_gives_the_window_and_the_request_status(tessera_group):
    confirmed = tessera_group.AccessWindowReadResponse.loads(
        response_bytes(1, 100, 2, {"open": True, "request": 2})
    )
    cancelled = tessera_group.AccessWindowReadResponse.loads(
        response_bytes(1, 100, 2, {"open": False, "request": 5})
    )

    assert tessera_group.describe_access_window(confirmed) == (
        "Access window open, last request: confirmed"
    )
    assert tessera_group.describe_access_window(cancelled) == (
        "Access window closed, last request: cancelled"
    )


@pytest.mark.verifies("FW-25")
def test_log_read_is_a_read_of_the_security_log_group_from_a_sequence_number(tessera_group):
    oldest = tessera_group.SecurityLogEventsRead()
    later = tessera_group.SecurityLogEventsRead(first=13)

    assert header(oldest) == (SMP_OPERATION_READ, SMP_VERSION_2, 107, 0)
    assert payload(oldest) == {}
    assert header(later) == (SMP_OPERATION_READ, SMP_VERSION_2, 107, 0)
    assert payload(later) == {"from": 13}


@pytest.mark.verifies("FW-25")
def test_page_of_events_gives_each_event_with_its_fields(tessera_group):
    body = {
        "events": [[7, 3, 42, 0, 7, 1, 1, 0, 0], [8, 3, 50, 0, 3, 1, 2, 1, 0]],
        "next": 9,
        "latest": 8,
        "healthy": True,
    }

    response = tessera_group.SecurityLogEventsReadResponse.loads(response_bytes(1, 107, 0, body))
    events = [tessera_group.SecurityLogEvent.from_fields(fields) for fields in response.events]

    assert events[1] == tessera_group.SecurityLogEvent(
        sequence=8, boot=3, uptime=50, time=0, type=3, detail=1, count=2, value=1, value2=0
    )
    assert [tessera_group.describe_security_log_event(event) for event in events] == [
        "7: start-up 3, 42 s: vCard written",
        "8: start-up 3, 50 s: wrong token user PIN (PW1), 1 retries left (2 times)",
    ]
    with pytest.raises(ValueError):
        tessera_group.SecurityLogEvent.from_fields([7, 3, 42, 0, 7, 1, 1, 0])


def event_of(tessera_group, kind: int, detail: int = 0, value: int = 0, value2: int = 0):
    """An event of the first start-up, once."""
    return tessera_group.SecurityLogEvent(
        sequence=1,
        boot=1,
        uptime=0,
        time=0,
        type=kind,
        detail=detail,
        count=1,
        value=value,
        value2=value2,
    )


@pytest.mark.verifies("FW-25")
@pytest.mark.parametrize(
    ("fields", "text"),
    [
        ((1, 0, 4, 1), "events not recorded: 4 above the write rate, 1 lost before the log"),
        ((2, 2), "token PIN setup rejected"),
        ((4, 4, 2), "security key PIN blocked until a power cycle"),
        ((5, 1, 2), "token user PIN (PW1) reset with the resetting code"),
        ((6, 2, 3), "factory reset of the security key: back to its factory state"),
        ((8, 0xFF, 2), "every password erased"),
        ((8, 3, 1), "password 3 written"),
        (
            (9, 1, 0x01020003, 0x01010000),
            "firmware 1.2.3 installed (update in test mode confirmed), after 1.1.0",
        ),
        ((10, 1, 0x01020003, 0x01010000), "update 1.2.3 reverted by the bootloader, 1.1.0 runs"),
        ((10, 0, 0, 0x01010000), "update reverted by the bootloader, 1.1.0 runs"),
        ((11, 0, 0x00020000, 0x01010000), "update 0.2.0 refused by the bootloader, 1.1.0 runs"),
        ((12, 0, 0x01020003), "image 1.2.3 uploaded"),
        ((13, 3), "upload window request timed out"),
        ((14, 1), "access window request confirmed"),
        ((15,), "bootloader request accepted"),
        ((16, 1, 120, 0), "parameter stable_boot_time_s set to 120"),
        ((16, 3, 2000, 1), "parameter quiesce_timeout_ms back to its default 2000"),
        ((16, 9, 5, 0), "parameter 9 set to 5"),
        ((19,), "user data erased"),
        ((19, 0x21), "user data erased, except: vCard, settings storage"),
        ((3, 9, 1), "wrong value 9, 1 retries left"),
        ((40, 1, 2, 3), "event of type 40, detail 1, values 2 and 3"),
    ],
)
def test_events_of_the_catalog_are_described(tessera_group, fields, text):
    assert tessera_group.describe_event(event_of(tessera_group, *fields)) == text


def test_time_of_an_event_is_shown_in_utc_when_the_badge_knew_it(tessera_group):
    event = tessera_group.SecurityLogEvent(
        sequence=2,
        boot=1,
        uptime=5,
        time=1798502400,
        type=15,
        detail=0,
        count=1,
        value=0,
        value2=0,
    )

    assert tessera_group.describe_security_log_event(event) == (
        "2: start-up 1, 5 s (2026-12-29T00:00:00+00:00): bootloader request accepted"
    )


def page_response(tessera_group, events: list[list[int]], next_sequence: int, latest: int):
    """A page of events as the badge answers it, the log healthy."""
    body = {"events": events, "next": next_sequence, "latest": latest, "healthy": True}
    return tessera_group.SecurityLogEventsReadResponse.loads(response_bytes(1, 107, 0, body))


def event_fields(sequence: int) -> list[int]:
    """The fields of an event of the vCard written, with a sequence number."""
    return [sequence, 1, sequence, 0, 7, 1, 1, 0, 0]


@pytest.mark.verifies("FW-25")
def test_read_follows_the_pages_until_the_latest_event(tessera_group):
    pages = {
        None: page_response(tessera_group, [event_fields(3), event_fields(4)], 5, 6),
        5: page_response(tessera_group, [event_fields(5), event_fields(6)], 7, 6),
    }
    requests = []

    async def exchange(request):
        requests.append(request.first)
        return pages[request.first]

    content = asyncio.run(tessera_group.read_events(exchange, None))

    assert requests == [None, 5]
    assert [event.sequence for event in content.events] == [3, 4, 5, 6]
    assert content.latest == 6
    assert content.healthy


def test_read_of_an_empty_log_asks_once(tessera_group):
    requests = []

    async def exchange(request):
        requests.append(request.first)
        return page_response(tessera_group, [], 1, 0)

    content = asyncio.run(tessera_group.read_events(exchange, 1))

    assert requests == [1]
    assert content.events == []
    assert content.latest == 0


def test_refused_read_ends_the_command(tessera_group):
    payload_bytes = cbor2.dumps({"rc": 11})
    response_header = SMP_HEADER.pack(1 | SMP_VERSION_2, 0, len(payload_bytes), 107, 0, 0)
    refused = tessera_group.SecurityLogErrorV1.loads(response_header + payload_bytes)

    async def exchange(request):
        return refused

    assert tessera_group.describe_error(refused) == "SMP error EACCESSDENIED"
    with pytest.raises(typer.Exit):
        asyncio.run(tessera_group.read_events(exchange, None))


def test_busy_security_log_is_described(tessera_group):
    payload_bytes = cbor2.dumps({"err": {"group": 107, "rc": 2}})
    response_header = SMP_HEADER.pack(1 | SMP_VERSION_2, 0, len(payload_bytes), 107, 0, 0)

    response = tessera_group.SecurityLogErrorV2.loads(response_header + payload_bytes)

    assert tessera_group.describe_error(response) == "group 107 error BUSY"


def test_access_and_log_commands_are_in_the_plugin(tessera_group):
    access = {command.name for command in tessera_group.access_app.registered_commands}
    log = {command.name for command in tessera_group.log_app.registered_commands}

    assert access == {"open", "status", "close"}
    assert log == {"read"}


def erase_state(tessera_group, request: int, step: int = 0, failed: int = 0):
    """A state of the erase of the user data as the badge answers it."""
    body = {"request": request, "step": step, "failed": failed}
    return tessera_group.UserDataEraseReadResponse.loads(response_bytes(1, 100, 5, body))


def follow(tessera_group, states: list):
    """Follow an erase whose reads give these states: the state returned, and the states left."""
    left = list(states)

    async def exchange(request):
        assert isinstance(request, tessera_group.UserDataEraseRead)
        return left.pop(0)

    return asyncio.run(tessera_group.follow_erase(exchange, interval=0.0)), left


@pytest.mark.verifies("REG-08", "FW-26")
def test_erase_commands_are_commands_4_and_5_of_the_system_group(tessera_group):
    write = tessera_group.UserDataEraseWrite()
    read = tessera_group.UserDataEraseRead()

    assert header(write) == (SMP_OPERATION_WRITE, SMP_VERSION_2, 100, 4)
    assert payload(write) == {}
    assert header(read) == (SMP_OPERATION_READ, SMP_VERSION_2, 100, 5)
    assert payload(read) == {}


@pytest.mark.verifies("REG-08", "FW-26")
@pytest.mark.parametrize(
    ("fields", "text"),
    [
        ((0,), "No erase in progress; last request: none"),
        ((1,), "No erase in progress; last request: pending"),
        ((2, 3), "Erase in progress, step 3 of 4; last request: confirmed"),
        ((2, 5), "User data erased, the badge restarts; last request: confirmed"),
        ((2, 0, 0x01), "Erase incomplete, not erased: vCard; last request: confirmed"),
        ((2, 0, 0xFF), "Erase not started, nothing erased; last request: confirmed"),
        ((9,), "No erase in progress; last request: 9"),
    ],
)
def test_state_of_the_erase_is_described(tessera_group, fields, text):
    assert tessera_group.describe_user_data_erase(erase_state(tessera_group, *fields)) == text


@pytest.mark.verifies("REG-08", "FW-26")
def test_erase_is_followed_to_the_completed_step(tessera_group):
    states = [(1,), (2,), (2, 1), (2, 2), (2, 3), (2, 4), (2, 5), (0,)]

    last, left = follow(tessera_group, [erase_state(tessera_group, *state) for state in states])

    assert last.step == tessera_group.UserDataEraseStep.COMPLETED
    assert len(left) == 1, "nothing read after the completed step"


@pytest.mark.verifies("REG-08", "FW-26")
def test_erase_that_leaves_data_ends_with_its_failed_parts(tessera_group):
    states = [(1,), (2, 2), (2, 3, 0x01), (2, 0, 0x01), (2, 0, 0x01)]

    last, left = follow(tessera_group, [erase_state(tessera_group, *state) for state in states])

    assert (last.step, last.failed) == (0, 0x01)
    assert left == []


def test_failed_parts_of_an_earlier_erase_do_not_end_the_next_one(tessera_group):
    """The confirmation is read before the first step: the failed parts are still the old ones."""
    states = [(1, 0, 0x01), (2, 0, 0x01), (2, 1), (2, 5)]

    last, left = follow(tessera_group, [erase_state(tessera_group, *state) for state in states])

    assert (last.step, last.failed) == (5, 0)
    assert left == []


@pytest.mark.parametrize("status", [3, 4, 5, 6])
def test_erase_that_the_user_does_not_confirm_ends_at_once(tessera_group, status):
    last, left = follow(
        tessera_group, [erase_state(tessera_group, 1), erase_state(tessera_group, status)]
    )

    assert last.request == status
    assert left == []


def test_erase_commands_are_in_the_plugin(tessera_group):
    names = {command.name for command in tessera_group.erase_app.registered_commands}

    assert names == {"request", "status"}
