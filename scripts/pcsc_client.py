#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""PC/SC client of the token, for the end-to-end tests over USB/IP (tests/usbip/).

Talks to the CCID interface of the badge through pcscd with pyscard, as the smart card programs
of a host do (GnuPG through scdaemon, OpenSC), and prints one JSON object on standard output.

Commands:
  readers           the readers that pcscd lists
  status            the state of the reader: a card present, and its answer to reset (ATR)
  transmit APDU...  connects to the card with T=1, sends each command APDU (hexadecimal) and
                    reads its response; with --reconnect, the card is powered off and on again
                    before each APDU after the first; with --hold, the card stays connected after
                    the last APDU until a line comes on standard input

transmit powers the card off when it disconnects (SCARD_UNPOWER_CARD): pcscd powers off the card
of the badge at once, which ends its token session. pcscd powers on an unpowered card when a
client connects, and powers off a card that no client uses after its grace period (5 s in
pcsc-lite 2.0).

--reader selects the first reader whose name holds the text (default: Tessera).

Exit status: 0 with the result of the command; 1 without pcscd, without the reader or without a
card, with {"error": TEXT}.

Runs with the test venv of the development image, for example:
    test-python scripts/pcsc_client.py transmit 00A4040006D27600012401
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from typing import Any

from smartcard.ATR import ATR
from smartcard.CardConnection import CardConnection
from smartcard.Exceptions import CardConnectionException, NoCardException
from smartcard.pcsc.PCSCExceptions import EstablishContextException, ListReadersException
from smartcard.scard import (
    SCARD_S_SUCCESS,
    SCARD_SCOPE_USER,
    SCARD_STATE_PRESENT,
    SCARD_STATE_UNAWARE,
    SCARD_UNPOWER_CARD,
    SCardEstablishContext,
    SCardGetStatusChange,
    SCardReleaseContext,
)
from smartcard.System import readers as list_readers

DEFAULT_READER = "Tessera"
# Wait of SCardGetStatusChange for the current state of the reader, in milliseconds.
STATUS_TIMEOUT_MS = 1000


class ClientError(Exception):
    """An error that the client reports as {"error": TEXT}."""


def find_reader(text: str):
    """The first reader whose name holds the text."""
    for reader in list_readers():
        if text in str(reader):
            return reader
    raise ClientError(f"no reader with {text!r}")


def command_readers(options: argparse.Namespace) -> dict[str, Any]:
    """The readers that pcscd lists."""
    del options
    return {"readers": [str(reader) for reader in list_readers()]}


def command_status(options: argparse.Namespace) -> dict[str, Any]:
    """The state of the reader, read with SCardGetStatusChange: a card present, and its ATR."""
    reader = str(find_reader(options.reader))
    result, context = SCardEstablishContext(SCARD_SCOPE_USER)
    if result != SCARD_S_SUCCESS:
        raise ClientError(f"no PC/SC context ({result:#x})")
    try:
        result, states = SCardGetStatusChange(
            context, STATUS_TIMEOUT_MS, [(reader, SCARD_STATE_UNAWARE)]
        )
        if result != SCARD_S_SUCCESS:
            raise ClientError(f"no state of the reader ({result:#x})")
        _, event_state, atr = states[0]
    finally:
        SCardReleaseContext(context)

    present = bool(event_state & SCARD_STATE_PRESENT)
    return {
        "reader": reader,
        "present": present,
        "atr": bytes(atr).hex() if present else None,
    }


def transmit(connection, apdu: bytes) -> dict[str, Any]:
    """Send one command APDU and read its response."""
    start = time.monotonic()
    data, status_byte_1, status_byte_2 = connection.transmit(list(apdu))
    return {
        "data": bytes(data).hex(),
        "status": f"{status_byte_1:02x}{status_byte_2:02x}",
        "seconds": round(time.monotonic() - start, 3),
    }


def command_transmit(options: argparse.Namespace) -> dict[str, Any]:
    """Connect with T=1 and send each command APDU, powering the card again if asked; then hold
    the connection if asked, and disconnect, powering the card off."""
    reader = find_reader(options.reader)
    connection = reader.createConnection()
    try:
        connection.connect(CardConnection.T1_protocol, disposition=SCARD_UNPOWER_CARD)
    except NoCardException as error:
        raise ClientError("no card") from error

    try:
        atr = bytes(connection.getATR())
        responses = []
        for index, apdu in enumerate(options.apdus):
            if options.reconnect and index > 0:
                connection.reconnect(
                    protocol=CardConnection.T1_protocol, disposition=SCARD_UNPOWER_CARD
                )
            responses.append(transmit(connection, bytes.fromhex(apdu)))
        atr_after = bytes(connection.getATR())
        if options.hold:
            sys.stdin.readline()
    finally:
        connection.disconnect()

    return {
        "reader": str(reader),
        "atr": atr.hex(),
        "t1": bool(ATR(list(atr)).isT1Supported()),
        "atr_after": atr_after.hex(),
        "responses": responses,
    }


def parse_arguments(arguments: list[str] | None) -> argparse.Namespace:
    """Arguments of the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reader", default=DEFAULT_READER, help="text of the reader name")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("readers", help="the readers that pcscd lists")
    commands.add_parser("status", help="the state of the reader")
    transmit_parser = commands.add_parser("transmit", help="send command APDUs")
    transmit_parser.add_argument("apdus", nargs="+", help="command APDUs, hexadecimal")
    transmit_parser.add_argument(
        "--reconnect", action="store_true", help="power the card again before each next APDU"
    )
    transmit_parser.add_argument(
        "--hold",
        action="store_true",
        help="keep the card connected after the last APDU until a line comes on standard input",
    )
    return parser.parse_args(arguments)


COMMANDS = {
    "readers": command_readers,
    "status": command_status,
    "transmit": command_transmit,
}


def main(arguments: list[str] | None = None) -> int:
    """Command line entry point."""
    options = parse_arguments(arguments)
    try:
        result = COMMANDS[options.command](options)
    except (ClientError, CardConnectionException) as error:
        print(json.dumps({"error": str(error)}))
        return 1
    except (EstablishContextException, ListReadersException) as error:
        print(json.dumps({"error": f"pcscd: {error}"}))
        return 1

    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
