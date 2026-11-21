# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""smpmgr plugin: the command groups of the Tessera badge on its management interface.

smpmgr loads the files named *_group.py of each directory given with --plugin-path, which must
come with an equals sign and before the command:

    smpmgr --port /dev/ttyACM0 --plugin-path=scripts/smpmgr tessera vcard read

Groups and commands of the badge (SMP, the protocol of MCUmgr):

- system, group 100: bootloader (command 0, write).
- vCard, group 101: the vCard of the NFC tag (command 0, read and write).

The badge receives messages of up to 640 bytes, enough for a whole vCard. Without --line-length
or --line-buffers, smpmgr sends at most two lines of 128 bytes, about 170 bytes of message, so
these commands then send up to six lines, as many as the badge buffers.
"""

from __future__ import annotations

import asyncio
import dataclasses
from enum import IntEnum, unique
from pathlib import Path
from typing import Annotated, cast

import typer
from smp import error as smperror
from smp import message as smpmessage
from smpclient import SMPClient
from smpclient.generics import error
from smpmgr.common import Options, connect_with_spinner, get_smpclient, smp_request

SYSTEM_GROUP = 100
VCARD_GROUP = 101
BOOTLOADER_COMMAND = 0
VCARD_COMMAND = 0
VCARD_SIZE_MAX = 483
"""Largest vCard that the NFC tag holds, in bytes."""
LINE_BUFFERS = 6
"""Lines of 128 bytes that the badge buffers for one message."""


@unique
class SystemGroupError(IntEnum):
    """Errors of the system group."""

    OK = 0
    UNKNOWN = 1
    """The request could not be handed to the application."""


@unique
class VCardGroupError(IntEnum):
    """Errors of the vCard group."""

    OK = 0
    UNKNOWN = 1
    TOO_LARGE = 2
    """The vCard is longer than the tag holds."""
    BUSY = 3
    """The NFC content service is busy, or did not answer in time: try again."""
    UNAVAILABLE = 4
    """The NFC content service is not running, or is quiesced for a reboot."""
    TAG = 5
    """The tag refused the operation, or its content does not read back as written."""
    NO_CONTENT = 6
    """The tag holds no NDEF content, as a factory-new tag."""
    FOREIGN_CONTENT = 7
    """The tag holds content that the badge did not write."""


def group_error_v2(errors: type[IntEnum]) -> type[smperror.ErrorV2]:
    """The SMP error response of a group, for its errors.

    Parametrised in a function: pydantic looks up the module of a generic model parametrised at
    module scope in sys.modules, where smpmgr does not register its plugins.
    """
    return smperror.ErrorV2[errors]


class SystemErrorV1(smperror.ErrorV1):
    """Error of the system group, original SMP protocol."""

    _GROUP_ID = SYSTEM_GROUP


class SystemErrorV2(group_error_v2(SystemGroupError)):
    """Error of the system group."""

    _GROUP_ID = SYSTEM_GROUP


class VCardErrorV1(smperror.ErrorV1):
    """Error of the vCard group, original SMP protocol."""

    _GROUP_ID = VCARD_GROUP


class VCardErrorV2(group_error_v2(VCardGroupError)):
    """Error of the vCard group."""

    _GROUP_ID = VCARD_GROUP


class BootloaderWriteRequest(smpmessage.WriteRequest):
    """Ask the application to reboot into the bootloader."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = BOOTLOADER_COMMAND


class BootloaderWriteResponse(smpmessage.WriteResponse):
    """The request was handed to the application, which decides."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = BOOTLOADER_COMMAND


class VCardReadRequest(smpmessage.ReadRequest):
    """Read the vCard of the NFC tag."""

    _GROUP_ID = VCARD_GROUP
    _COMMAND_ID = VCARD_COMMAND


class VCardReadResponse(smpmessage.ReadResponse):
    """The vCard of the NFC tag."""

    _GROUP_ID = VCARD_GROUP
    _COMMAND_ID = VCARD_COMMAND

    vcard: bytes
    """vCard, empty if it was erased."""


class VCardWriteRequest(smpmessage.WriteRequest):
    """Write the vCard of the NFC tag, or erase it with empty bytes."""

    _GROUP_ID = VCARD_GROUP
    _COMMAND_ID = VCARD_COMMAND

    vcard: bytes
    """vCard, stored as written, at most VCARD_SIZE_MAX bytes."""


class VCardWriteResponse(smpmessage.WriteResponse):
    """The tag holds the vCard."""

    _GROUP_ID = VCARD_GROUP
    _COMMAND_ID = VCARD_COMMAND


class BootloaderWrite(BootloaderWriteRequest):
    """Bootloader request, with its responses for smpclient."""

    _Response = BootloaderWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class VCardRead(VCardReadRequest):
    """vCard read, with its responses for smpclient."""

    _Response = VCardReadResponse
    _ErrorV1 = VCardErrorV1
    _ErrorV2 = VCardErrorV2


class VCardWrite(VCardWriteRequest):
    """vCard write, with its responses for smpclient."""

    _Response = VCardWriteResponse
    _ErrorV1 = VCardErrorV1
    _ErrorV2 = VCardErrorV2


app = typer.Typer(
    name="tessera", help="Command groups of the Tessera badge: system (100) and vCard (101)."
)
vcard_app = typer.Typer(name="vcard", help="The vCard of the NFC tag (group 101).")
app.add_typer(vcard_app)


def badge_client(context: typer.Context) -> SMPClient:
    """SMP client for the badge: six lines per message unless the line options are given."""
    options = cast(Options, context.obj)
    if options.line_length is None and options.line_buffers is None and options.mtu is None:
        options = dataclasses.replace(options, line_buffers=LINE_BUFFERS)
    return get_smpclient(options)


def describe_error(response: smperror.ErrorV1 | smperror.ErrorV2) -> str:
    """Text of an error response: the error of the group, or the generic SMP error."""
    if isinstance(response, smperror.ErrorV2):
        return f"group {int(response.err.group)} error {response.err.rc.name}"
    return f"SMP error {response.rc.name}"


def send(context: typer.Context, request: smpmessage.Request) -> smpmessage.Response:
    """Send a request to the badge and return its response; exit with status 1 on an error."""
    client = badge_client(context)

    async def exchange() -> smpmessage.Response:
        await connect_with_spinner(client)
        return await smp_request(client, request)  # type: ignore[arg-type]

    response = asyncio.run(exchange())
    if error(response):
        typer.echo(f"Refused: {describe_error(response)}", err=True)
        raise typer.Exit(code=1)
    return response


@app.command()
def bootloader(context: typer.Context) -> None:
    """Ask the badge to reboot into the bootloader, which it does only with USB power."""
    send(context, BootloaderWrite())
    typer.echo("Bootloader requested")


@vcard_app.command()
def read(
    context: typer.Context,
    output: Annotated[
        Path | None, typer.Option(help="File for the vCard; standard output without it.")
    ] = None,
) -> None:
    """Read the vCard of the NFC tag."""
    response = cast(VCardReadResponse, send(context, VCardRead()))
    if output is None:
        typer.echo(response.vcard.decode("utf-8", errors="replace"), nl=False)
    else:
        output.write_bytes(response.vcard)
        typer.echo(f"vCard read: {len(response.vcard)} bytes")


@vcard_app.command()
def write(
    context: typer.Context,
    vcard: Annotated[Path, typer.Argument(help="File with the vCard (text/vcard).")],
) -> None:
    """Write the vCard of the NFC tag. The badge stores it as written."""
    data = vcard.read_bytes()
    if not data:
        typer.echo("The file is empty: to erase the vCard, use the erase command.", err=True)
        raise typer.Exit(code=2)
    if len(data) > VCARD_SIZE_MAX:
        typer.echo(f"The vCard has {len(data)} bytes, more than {VCARD_SIZE_MAX}.", err=True)
        raise typer.Exit(code=2)
    send(context, VCardWrite(vcard=data))
    typer.echo(f"vCard written: {len(data)} bytes")


@vcard_app.command()
def erase(context: typer.Context) -> None:
    """Erase the vCard: the tag then holds an empty NDEF message."""
    send(context, VCardWrite(vcard=b""))
    typer.echo("vCard erased")
