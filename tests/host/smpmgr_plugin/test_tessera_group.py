# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/smpmgr/tessera_group.py, the smpmgr plugin of the badge command groups.

The group and command IDs and the error codes are those of the firmware
(lib/transport/usb/usb_transport_management.h).
"""

import struct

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
    assert [error.value for error in tessera_group.SystemGroupError] == [0, 1]


def test_plugin_is_an_smpmgr_command_group(tessera_group):
    assert isinstance(tessera_group.app, typer.Typer)
    assert tessera_group.app.info.name == "tessera"
