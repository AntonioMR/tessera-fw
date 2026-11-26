# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""smpmgr plugin: the command groups of the Tessera badge on its management interface.

smpmgr loads the files named *_group.py of each directory given with --plugin-path, which must
come with an equals sign and before the command:

    smpmgr --port /dev/ttyACM0 --plugin-path=scripts/smpmgr tessera vcard read

Groups and commands of the badge (SMP, the protocol of MCUmgr):

- system, group 100: bootloader (command 0, write), upload window (command 1, read and write).
- vCard, group 101: the vCard of the NFC tag (command 0, read and write).
- password, group 102: the password slots, never their passwords: slots (command 0, read),
  password (1, write), clear (2, write), clear all (3, write).

The badge receives messages of up to 640 bytes, enough for a whole vCard. Without --line-length
or --line-buffers, smpmgr sends at most two lines of 128 bytes, about 170 bytes of message, so
these commands then send up to six lines, as many as the badge buffers.

Image uploads use the image group of smpmgr itself, while the upload window is open: open it with
`tessera upload-window open` and a short press on a button of the badge, then run
`smpmgr --line-buffers 6 image upload FILE`. A completed upload closes the window.
"""

from __future__ import annotations

import asyncio
import dataclasses
import sys
import time
from enum import IntEnum, unique
from pathlib import Path
from typing import Annotated, cast

import typer
from pydantic import BaseModel, ConfigDict
from smp import error as smperror
from smp import message as smpmessage
from smpclient import SMPClient
from smpclient.generics import error
from smpmgr.common import Options, connect_with_spinner, get_smpclient, smp_request

SYSTEM_GROUP = 100
VCARD_GROUP = 101
PASSWORD_GROUP = 102
BOOTLOADER_COMMAND = 0
UPLOAD_WINDOW_COMMAND = 1
VCARD_COMMAND = 0
PASSWORD_SLOTS_COMMAND = 0
PASSWORD_COMMAND = 1
PASSWORD_CLEAR_COMMAND = 2
PASSWORD_CLEAR_ALL_COMMAND = 3
VCARD_SIZE_MAX = 483
"""Largest vCard that the NFC tag holds, in bytes."""
LINE_BUFFERS = 6
"""Lines of 128 bytes that the badge buffers for one message."""
PASSWORD_SLOT_COUNT = 4
"""Password slots: two per user button."""
PASSWORD_SIZE_MAX = 128
"""Largest password in UTF-8, in bytes (64 characters of the layouts)."""
LAYOUTS = {"es-ES": 0, "en-US": 1}
"""Keyboard layouts of the hosts, by name: Spanish (Spain), English (United States)."""
UPLOAD_WINDOW_WAIT = 40.0
"""Longest wait for the user to answer an upload window request, in seconds: above the 30 s
confirmation timeout of the badge."""
UPLOAD_WINDOW_POLL_INTERVAL = 0.5
"""Time between two reads of the upload window while the request waits for the user, in
seconds."""


@unique
class SystemGroupError(IntEnum):
    """Errors of the system group."""

    OK = 0
    UNKNOWN = 1
    """The request could not be handed to the application."""
    BUSY = 2
    """Another request waits for a confirmation of the user: try again later."""


@unique
class UploadWindowStatus(IntEnum):
    """Status of the last upload window request."""

    NONE = 0
    """No request since the start-up of the badge."""
    PENDING = 1
    """The request waits for the user."""
    CONFIRMED = 2
    """The user confirmed it: the window opened."""
    REJECTED = 3
    """The user rejected it."""
    TIMED_OUT = 4
    """The user did not answer in time."""
    CANCELLED = 5
    """Cancelled: the badge left normal operation or changed power source, or the host
    unconfigured the USB device."""
    BUSY = 6
    """Not started: a request of another function, made at the same time, was already waiting
    for the user. Try again later."""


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


@unique
class PasswordGroupError(IntEnum):
    """Errors of the password group."""

    OK = 0
    UNKNOWN = 1
    INVALID_SLOT = 2
    """No such slot."""
    INVALID_LAYOUT = 3
    """No such keyboard layout."""
    EMPTY = 4
    """An empty password."""
    TOO_LONG = 5
    """More than 64 characters, or more than 128 bytes."""
    NOT_UTF8 = 6
    """Not well-formed UTF-8, from the character at the position."""
    CHARACTER_NOT_TYPED = 7
    """The layout does not type the character at the position."""
    TOO_MANY_OMITTED = 8
    """As many characters left out as the password has, or more."""
    BUSY = 9
    """The password keyboard service is busy, or did not answer in time: try again."""
    UNAVAILABLE = 10
    """The password keyboard or crypto service is not running, or stops."""
    NOT_PAIRED = 11
    """The unit is not paired with its secure element."""
    SECURE_ELEMENT = 12
    """The secure element does not answer, or its response is corrupted."""
    INVALID_AREA = 13
    """The password area holds other data or a damaged record: clear all."""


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


class PasswordErrorV1(smperror.ErrorV1):
    """Error of the password group, original SMP protocol."""

    _GROUP_ID = PASSWORD_GROUP


class PasswordErrorV2(group_error_v2(PasswordGroupError)):
    """Error of the password group, with the position of a refused character."""

    _GROUP_ID = PASSWORD_GROUP

    position: int | None = None
    """Position of the refused character, from 0: NOT_UTF8 and CHARACTER_NOT_TYPED."""


class BootloaderWriteRequest(smpmessage.WriteRequest):
    """Ask the application to reboot into the bootloader."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = BOOTLOADER_COMMAND


class BootloaderWriteResponse(smpmessage.WriteResponse):
    """The request was handed to the application, which decides."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = BOOTLOADER_COMMAND


class UploadWindowWriteRequest(smpmessage.WriteRequest):
    """Ask the user to confirm the upload window on a button."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = UPLOAD_WINDOW_COMMAND


class UploadWindowWriteResponse(smpmessage.WriteResponse):
    """The request waits for the user: the response does not wait."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = UPLOAD_WINDOW_COMMAND


class UploadWindowReadRequest(smpmessage.ReadRequest):
    """Read the upload window and the status of the last request."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = UPLOAD_WINDOW_COMMAND


class UploadWindowReadResponse(smpmessage.ReadResponse):
    """The upload window and the status of the last request."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = UPLOAD_WINDOW_COMMAND

    open: bool
    """The window is open: the badge accepts image uploads."""
    request: int
    """Status of the last request, a value of UploadWindowStatus."""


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


class PasswordSlot(BaseModel):
    """A password slot: its settings, never its password."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    stored: bool
    """The slot holds a password."""
    layout: int
    """Keyboard layout of the host, a value of LAYOUTS."""
    omitted: int
    """Characters left out without the trusted phone; 0: typed only with it."""
    enter: bool
    """Enter after the complete password."""


class PasswordSlotsReadRequest(smpmessage.ReadRequest):
    """List the password slots."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_SLOTS_COMMAND


class PasswordSlotsReadResponse(smpmessage.ReadResponse):
    """The password slots, in order."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_SLOTS_COMMAND

    slots: list[PasswordSlot]


# The annotations are strings: pydantic looks PasswordSlot up in sys.modules, where smpmgr does not
# register its plugins, so it is given here.
PasswordSlotsReadResponse.model_rebuild(_types_namespace={"PasswordSlot": PasswordSlot})


class PasswordWriteRequest(smpmessage.WriteRequest):
    """Write the password of a slot, with its settings."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_COMMAND

    slot: int
    password: str
    layout: int
    omitted: int
    enter: bool = False


class PasswordWriteResponse(smpmessage.WriteResponse):
    """The slot holds the password."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_COMMAND


class PasswordClearWriteRequest(smpmessage.WriteRequest):
    """Erase the password of a slot."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_CLEAR_COMMAND

    slot: int


class PasswordClearWriteResponse(smpmessage.WriteResponse):
    """The slot holds no password."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_CLEAR_COMMAND


class PasswordClearAllWriteRequest(smpmessage.WriteRequest):
    """Erase every password and format the password area."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_CLEAR_ALL_COMMAND


class PasswordClearAllWriteResponse(smpmessage.WriteResponse):
    """No slot holds a password."""

    _GROUP_ID = PASSWORD_GROUP
    _COMMAND_ID = PASSWORD_CLEAR_ALL_COMMAND


class BootloaderWrite(BootloaderWriteRequest):
    """Bootloader request, with its responses for smpclient."""

    _Response = BootloaderWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class UploadWindowWrite(UploadWindowWriteRequest):
    """Upload window request, with its responses for smpclient."""

    _Response = UploadWindowWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class UploadWindowRead(UploadWindowReadRequest):
    """Upload window read, with its responses for smpclient."""

    _Response = UploadWindowReadResponse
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


class PasswordSlotsRead(PasswordSlotsReadRequest):
    """Slots list, with its responses for smpclient."""

    _Response = PasswordSlotsReadResponse
    _ErrorV1 = PasswordErrorV1
    _ErrorV2 = PasswordErrorV2


class PasswordWrite(PasswordWriteRequest):
    """Password write, with its responses for smpclient."""

    _Response = PasswordWriteResponse
    _ErrorV1 = PasswordErrorV1
    _ErrorV2 = PasswordErrorV2


class PasswordClear(PasswordClearWriteRequest):
    """Password clear, with its responses for smpclient."""

    _Response = PasswordClearWriteResponse
    _ErrorV1 = PasswordErrorV1
    _ErrorV2 = PasswordErrorV2


class PasswordClearAll(PasswordClearAllWriteRequest):
    """Clear of every password, with its responses for smpclient."""

    _Response = PasswordClearAllWriteResponse
    _ErrorV1 = PasswordErrorV1
    _ErrorV2 = PasswordErrorV2


app = typer.Typer(
    name="tessera",
    help="Command groups of the Tessera badge: system (100), vCard (101) and password (102).",
)
upload_window_app = typer.Typer(
    name="upload-window",
    help="The upload window (group 100): image uploads only while the user opened it.",
)
app.add_typer(upload_window_app)
vcard_app = typer.Typer(name="vcard", help="The vCard of the NFC tag (group 101).")
app.add_typer(vcard_app)
password_app = typer.Typer(
    name="password", help="The password slots (group 102). No command reads a password."
)
app.add_typer(password_app)


def badge_client(context: typer.Context) -> SMPClient:
    """SMP client for the badge: six lines per message unless the line options are given."""
    options = cast(Options, context.obj)
    if options.line_length is None and options.line_buffers is None and options.mtu is None:
        options = dataclasses.replace(options, line_buffers=LINE_BUFFERS)
    return get_smpclient(options)


def describe_error(response: smperror.ErrorV1 | smperror.ErrorV2) -> str:
    """Text of an error response: the error of the group, or the generic SMP error."""
    if isinstance(response, smperror.ErrorV2):
        text = f"group {int(response.err.group)} error {response.err.rc.name}"
        position = getattr(response, "position", None)
        if position is not None:
            text += f" at character {position + 1}"
        return text
    return f"SMP error {response.rc.name}"


def refuse_on_error(response: smpmessage.Response) -> None:
    """Exit with status 1 if the response is an error."""
    if error(response):
        typer.echo(f"Refused: {describe_error(response)}", err=True)
        raise typer.Exit(code=1)


def send(context: typer.Context, request: smpmessage.Request) -> smpmessage.Response:
    """Send a request to the badge and return its response; exit with status 1 on an error."""
    client = badge_client(context)

    async def exchange() -> smpmessage.Response:
        await connect_with_spinner(client)
        return await smp_request(client, request)  # type: ignore[arg-type]

    response = asyncio.run(exchange())
    refuse_on_error(response)
    return response


@app.command()
def bootloader(context: typer.Context) -> None:
    """Ask the badge to reboot into the bootloader, which it does only with USB power."""
    send(context, BootloaderWrite())
    typer.echo("Bootloader requested")


def describe_upload_window(response: UploadWindowReadResponse) -> str:
    """Text of the upload window and of the status of its last request."""
    window = "open" if response.open else "closed"
    try:
        status = UploadWindowStatus(response.request).name.lower().replace("_", " ")
    except ValueError:
        status = str(response.request)
    return f"Upload window {window}, last request: {status}"


@upload_window_app.command("open")
def upload_window_open(
    context: typer.Context,
    wait: Annotated[
        bool,
        typer.Option(help="Wait for the answer of the user, and exit with 1 unless confirmed."),
    ] = True,
) -> None:
    """Ask the user to open the upload window: a short press on a button of the badge confirms,
    a multiple press rejects."""
    client = badge_client(context)

    async def request_window() -> UploadWindowReadResponse | None:
        await connect_with_spinner(client)
        refuse_on_error(await smp_request(client, UploadWindowWrite()))  # type: ignore[arg-type]
        if not wait:
            return None
        typer.echo("Confirm on the badge: a short press on a button (a multiple press rejects)")
        deadline = time.monotonic() + UPLOAD_WINDOW_WAIT
        while True:
            response = await smp_request(client, UploadWindowRead())  # type: ignore[arg-type]
            refuse_on_error(response)
            state = cast(UploadWindowReadResponse, response)
            if state.request != UploadWindowStatus.PENDING or time.monotonic() > deadline:
                return state
            await asyncio.sleep(UPLOAD_WINDOW_POLL_INTERVAL)

    state = asyncio.run(request_window())
    if state is None:
        typer.echo("Upload window requested")
        return
    typer.echo(describe_upload_window(state))
    if not state.open or state.request != UploadWindowStatus.CONFIRMED:
        raise typer.Exit(code=1)


@upload_window_app.command("status")
def upload_window_status(context: typer.Context) -> None:
    """Show whether the upload window is open, and the status of its last request."""
    response = cast(UploadWindowReadResponse, send(context, UploadWindowRead()))
    typer.echo(describe_upload_window(response))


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


def layout_name(layout: int) -> str:
    """Name of a keyboard layout, or its number for a layout that this tool does not know."""
    names = {value: name for name, value in LAYOUTS.items()}
    return names.get(layout, str(layout))


def read_password(from_stdin: bool) -> str:
    """The password to write: one line of standard input, or typed twice at a hidden prompt."""
    if from_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return typer.prompt("Password", hide_input=True, confirmation_prompt=True)


@password_app.command("list")
def password_list(context: typer.Context) -> None:
    """List the password slots: whether each one holds a password, and its settings."""
    response = cast(PasswordSlotsReadResponse, send(context, PasswordSlotsRead()))
    for slot, status in enumerate(response.slots):
        if not status.stored:
            typer.echo(f"Slot {slot}: empty")
            continue
        typed = (
            f"{status.omitted} characters left out without the trusted phone"
            if status.omitted
            else "typed only with the trusted phone"
        )
        enter = ", Enter" if status.enter else ""
        typer.echo(f"Slot {slot}: {layout_name(status.layout)}, {typed}{enter}")


@password_app.command("write")
def password_write(
    context: typer.Context,
    slot: Annotated[int, typer.Argument(help=f"Slot, 0 to {PASSWORD_SLOT_COUNT - 1}.")],
    omitted: Annotated[
        int,
        typer.Option(
            help="Characters left out at the end without the trusted phone, typed by hand. "
            "0: the password is typed only with the trusted phone."
        ),
    ],
    layout: Annotated[
        str, typer.Option(help=f"Keyboard layout of the host: {', '.join(LAYOUTS)}.")
    ] = "es-ES",
    enter: Annotated[bool, typer.Option(help="Press Enter after the complete password.")] = False,
    stdin: Annotated[
        bool, typer.Option(help="Read the password from standard input instead of a prompt.")
    ] = False,
) -> None:
    """Write the password of a slot. It is never read back: keep it elsewhere too."""
    if layout not in LAYOUTS:
        typer.echo(f"Unknown layout {layout}: use one of {', '.join(LAYOUTS)}.", err=True)
        raise typer.Exit(code=2)
    password = read_password(stdin)
    if not password:
        typer.echo("The password is empty.", err=True)
        raise typer.Exit(code=2)
    if len(password.encode("utf-8")) > PASSWORD_SIZE_MAX:
        typer.echo(f"The password is longer than {PASSWORD_SIZE_MAX} bytes.", err=True)
        raise typer.Exit(code=2)
    send(
        context,
        PasswordWrite(
            slot=slot, password=password, layout=LAYOUTS[layout], omitted=omitted, enter=enter
        ),
    )
    typer.echo(f"Password of slot {slot} written")


@password_app.command("clear")
def password_clear(
    context: typer.Context,
    slot: Annotated[int, typer.Argument(help=f"Slot, 0 to {PASSWORD_SLOT_COUNT - 1}.")],
) -> None:
    """Erase the password of a slot."""
    send(context, PasswordClear(slot=slot))
    typer.echo(f"Password of slot {slot} erased")


@password_app.command("clear-all")
def password_clear_all(
    context: typer.Context,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for a confirmation.")] = False,
) -> None:
    """Erase every password, and format the password area if it holds other data."""
    if not yes:
        typer.confirm("Erase every password of the badge?", abort=True)
    send(context, PasswordClearAll())
    typer.echo("Every password erased")
