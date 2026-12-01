# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/smpmgr/tessera_group.py, the smpmgr plugin of the badge command groups.

The group and command IDs and the error codes are those of the firmware
(lib/transport/usb/usb_transport_management.h).
"""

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
