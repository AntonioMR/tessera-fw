# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""smpmgr plugin: the command groups of the Tessera badge on its management interface.

smpmgr loads the files named *_group.py of each directory given with --plugin-path, which must
come with an equals sign and before the command:

    smpmgr --port /dev/ttyACM0 --plugin-path=scripts/smpmgr tessera vcard read

Groups and commands of the badge (SMP, the protocol of MCUmgr):

- system, group 100: bootloader (command 0, write), upload window (command 1, read and write),
  access window (2, read and write), access window close (3, write), erase of the user data (4,
  write), which needs the access window open, and its state (5, read), in every state.
- vCard, group 101: the vCard of the NFC tag (command 0, read and write).
- password, group 102: the password slots, never their passwords: slots (command 0, read),
  password (1, write), clear (2, write), clear all (3, write).
- token, group 103: the first use of the OpenPGP card, which has no default PIN: state (command
  0, read), setup of the first PINs (1, write), which the user confirms on a button.
- fault, group 104: the fault report (command 0, read): the reset reason, the last fault and the
  fault counters; the stack uses measured by the supervisor (1, read). Both change nothing and
  answer in every state, Error included.
- version, group 105: the version information (command 0, read) of the application, the hardware
  revision and the bootloader, with the slot of MCUboot that runs. In every state, Error included.
- parameter, group 106: the runtime parameters of the settings service: parameters (command 0,
  read), in every state; set (1, write) and reset (2, write), in Run only. A parameter is named by
  its name, which never changes; the list keeps the order of the firmware, where a new parameter
  comes last.
- security log, group 107: the events of the security event log (command 0, read), a page at a
  time, in Run only and while the access window is open.

The badge receives messages of up to 640 bytes, enough for a whole vCard. Without --line-length
or --line-buffers, smpmgr sends at most two lines of 128 bytes, about 170 bytes of message, so
these commands then send up to six lines, as many as the badge buffers.

Image uploads use the image group of smpmgr itself, while the upload window is open: open it with
`tessera upload-window open` and a short press on a button of the badge, then run
`smpmgr --line-buffers 6 image upload FILE`. A completed upload closes the window.

The security event log is read while the access window is open: open it with `tessera access open`
and a short press on a button of the badge, then run `tessera log read`. The window closes after
its timeout, when the badge leaves normal operation, or with `tessera access close`.

`tessera erase request` erases every user data of the badge, with the access window open and
another short press on a button: the vCard, the passwords, the security key, the OpenPGP card, the
parameters and the security event log. The badge then restarts in its factory default state.
"""

from __future__ import annotations

import asyncio
import dataclasses
import datetime
import json
import sys
import time
from collections.abc import Awaitable, Callable
from enum import IntEnum, unique
from pathlib import Path
from typing import Annotated, NamedTuple, cast

import typer
from pydantic import BaseModel, ConfigDict, Field
from smp import error as smperror
from smp import message as smpmessage
from smpclient import SMPClient
from smpclient.generics import error
from smpmgr.common import Options, connect_with_spinner, get_smpclient, smp_request

SYSTEM_GROUP = 100
VCARD_GROUP = 101
PASSWORD_GROUP = 102
TOKEN_GROUP = 103
BOOTLOADER_COMMAND = 0
UPLOAD_WINDOW_COMMAND = 1
ACCESS_WINDOW_COMMAND = 2
ACCESS_WINDOW_CLOSE_COMMAND = 3
USER_DATA_ERASE_COMMAND = 4
USER_DATA_ERASE_STATE_COMMAND = 5
VCARD_COMMAND = 0
PASSWORD_SLOTS_COMMAND = 0
PASSWORD_COMMAND = 1
PASSWORD_CLEAR_COMMAND = 2
PASSWORD_CLEAR_ALL_COMMAND = 3
TOKEN_STATE_COMMAND = 0
TOKEN_SETUP_COMMAND = 1
FAULT_GROUP = 104
FAULT_REPORT_COMMAND = 0
FAULT_STACKS_COMMAND = 1
# Module order of a fault that no module caused, and of the stack of the supervisor.
FAULT_MODULE_UNATTRIBUTABLE = 0xFFFFFFFF
VERSION_GROUP = 105
VERSION_COMMAND = 0
# Images of a version information (enum version_image of include/tessera/version.h).
VERSION_IMAGES = {0: "application", 1: "MCUboot S0", 2: "MCUboot S1"}
VERSION_IMAGE_APPLICATION = 0
VERSION_IMAGE_MCUBOOT_S1 = 2
# Classes of the signing keys (enum version_signing_keys of include/tessera/version.h).
VERSION_SIGNING_KEYS = {0: "not signed by the build", 1: "development keys", 2: "production keys"}
# Flags of a version information (VERSION_INFO_FLAG_ of include/tessera/version.h).
VERSION_FLAG_DIRTY = 0x0001
VERSION_FLAG_RELEASE = 0x0002
VERSION_FLAG_NO_COMMIT = 0x0004
# Slot of the bootloader when no slot runs one, and the names of the slots.
VERSION_NO_SLOT = 255
BOOTLOADER_SLOT_NAMES = ("S0", "S1")
PARAMETER_GROUP = 106
PARAMETERS_COMMAND = 0
PARAMETER_SET_COMMAND = 1
PARAMETER_RESET_COMMAND = 2
SECURITY_LOG_GROUP = 107
SECURITY_LOG_EVENTS_COMMAND = 0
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
TOKEN_PIN_SIZE_MAX = 127
"""Longest PIN of the OpenPGP card, in bytes of UTF-8."""
TOKEN_PIN_SIZE_MIN = {"pw1": 6, "pw3": 8, "rc": 8}
"""Shortest user PIN (PW1), admin PIN (PW3) and resetting code, in bytes of UTF-8."""
TOKEN_SETUP_WAIT = 40.0
"""Longest wait for the user to answer a setup request, in seconds: above the 30 s confirmation
timeout of the badge."""
ACCESS_WINDOW_WAIT = 40.0
"""Longest wait for the user to answer an access window request, in seconds: above the 30 s
confirmation timeout of the badge."""
USER_DATA_ERASE_CONFIRMATION_WAIT = 40.0
"""Longest wait for the user to answer an erase request, in seconds: above the 30 s confirmation
timeout of the badge."""
USER_DATA_ERASE_WAIT = 100.0
"""Longest wait for the end of a confirmed erase, in seconds: above the four steps of the badge,
of 20 s at most."""
USER_DATA_ERASE_POLL_INTERVAL = 0.5
"""Time between two reads of the state of the erase, in seconds: below the 2 s that the badge
stays in the completed step before it restarts."""
USER_DATA_ERASE_PARTS = (
    "vCard",
    "passwords",
    "security key",
    "OpenPGP card",
    "public keys and certificates",
    "settings storage",
    "record in the security log",
    "marker of the erase",
)
"""Parts of an erase by the bit of their failure (enum user_data_erase_part of
include/tessera/user_data_erase.h)."""
USER_DATA_ERASE_PARTS_ALL = 0xFF
"""Failed parts of an erase that did not start: nothing was erased."""
FAULT_STACKS_PAGES_MAX = 16
"""Pages of stacks that a command reads at most, so that it always ends."""
SECURITY_LOG_PAGES_MAX = 64
"""Most pages that a read asks for: the log keeps 64 events, at least one per page."""
# Values of the details and values of the events (include/tessera/security_log.h).
SECURITY_LOG_PINS = {
    1: "token user PIN (PW1)",
    2: "token resetting code",
    3: "token admin PIN (PW3)",
    4: "security key PIN",
}
SECURITY_LOG_PIN_BLOCKS = {1: "until a reset", 2: "until a power cycle"}
SECURITY_LOG_PIN_CHANGES = {
    1: "changed",
    2: "reset with the resetting code",
    3: "reset after the admin PIN",
    4: "set",
    5: "cleared",
}
SECURITY_LOG_OUTCOMES = {1: "confirmed", 2: "rejected", 3: "timed out", 4: "failed"}
SECURITY_LOG_FUNCTIONS = {1: "token", 2: "security key"}
SECURITY_LOG_FACTORY_RESET_STEPS = {
    1: "erased",
    2: "erase completed after a power loss",
    3: "back to its factory state",
}
SECURITY_LOG_CHANGES = {1: "written", 2: "erased"}
SECURITY_LOG_INSTALLATIONS = {1: "update in test mode confirmed", 2: "new version at start-up"}
SECURITY_LOG_PARAMETER_CHANGES = {0: "set to", 1: "back to its default"}
SECURITY_LOG_ALL_SLOTS = 0xFF
"""Detail of a password event about every slot."""
SECURITY_LOG_VERSION_KNOWN = 1
"""Detail of an update reverted whose value holds the version of the reverted image."""
PARAMETER_NAMES = (
    "faults_before_quarantine",
    "stable_boot_time_s",
    "inactivity_timeout_s",
    "quiesce_timeout_ms",
)
"""Names of the runtime parameters by identifier (enum settings_service_parameter)."""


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
class AccessWindowStatus(IntEnum):
    """Status of the last access window request."""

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
class UserDataEraseStatus(IntEnum):
    """Status of the last request to erase the user data."""

    NONE = 0
    """No request since the start-up of the badge."""
    PENDING = 1
    """The request waits for the user."""
    CONFIRMED = 2
    """The user confirmed it: the erase starts."""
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
class UserDataEraseStep(IntEnum):
    """Step of an erase of the user data (enum user_data_erase_step of
    include/tessera/user_data_erase.h)."""

    NONE = 0
    """No erase in progress."""
    BEGIN = 1
    SERVICES = 2
    STORAGE = 3
    END = 4
    COMPLETED = 5
    """Every part is erased: the badge restarts shortly."""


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


@unique
class TokenGroupError(IntEnum):
    """Errors of the token group."""

    OK = 0
    UNKNOWN = 1
    BUSY = 2
    """A confirmation of the user is pending, or the token did not answer in time: try again."""
    UNAVAILABLE = 3
    """The token or the crypto service is not running."""
    NOT_PAIRED = 4
    """The unit is not paired with its secure element, or the secure element is not
    configured."""
    SECURE_ELEMENT = 5
    """The secure element does not answer, or its response is corrupted."""
    NOT_FACTORY = 6
    """The card is not in its factory state: change the PINs with GnuPG."""
    INVALID_PIN = 7
    """A PIN is shorter or longer than its limits."""
    INVALID_AREA = 8
    """The OpenPGP area holds other data or a damaged record."""


@unique
class TokenSetupStatus(IntEnum):
    """Status of the last setup request."""

    NONE = 0
    """No request since the start-up of the badge."""
    PENDING = 1
    """The request waits for the user."""
    DONE = 2
    """The user confirmed it: the card holds its PINs."""
    REJECTED = 3
    """The user rejected it."""
    TIMED_OUT = 4
    """The user did not answer in time."""
    CANCELLED = 5
    """Cancelled: the badge left normal operation."""
    BUSY = 6
    """Not started: a request of another function was already waiting for the user."""
    FAILED = 7
    """The user confirmed it, but the secure element did not store the PINs."""


@unique
class FaultGroupError(IntEnum):
    """Errors of the fault group: none of its own, the generic SMP errors only."""

    OK = 0


@unique
class VersionGroupError(IntEnum):
    """Errors of the version group: none of its own, the generic SMP errors only."""

    OK = 0


@unique
class ParameterGroupError(IntEnum):
    """Errors of the parameter group."""

    OK = 0
    UNKNOWN = 1
    NO_SUCH_PARAMETER = 2
    """No parameter has this name: see the names with `tessera parameter list`."""
    OUT_OF_RANGE = 3
    """The value is outside the range of the parameter."""
    BUSY = 4
    """The settings service did not answer in time; the change may still apply."""
    UNAVAILABLE = 5
    """The settings service does not run."""


@unique
class SecurityLogGroupError(IntEnum):
    """Errors of the security log group."""

    OK = 0
    UNKNOWN = 1
    BUSY = 2
    """The security event log did not answer in time: try again."""
    UNAVAILABLE = 3
    """The security event log does not run."""


@unique
class SecurityLogEventType(IntEnum):
    """Type of an event of the security log (enum security_log_event_type of
    include/tessera/security_log.h). A new type comes last."""

    EVENTS_SUPPRESSED = 1
    PIN_SETUP = 2
    PIN_WRONG = 3
    PIN_BLOCKED = 4
    PIN_CHANGED = 5
    FACTORY_RESET = 6
    VCARD_CHANGED = 7
    PASSWORD_CHANGED = 8
    FIRMWARE_INSTALLED = 9
    UPDATE_REVERTED = 10
    UPDATE_REFUSED = 11
    IMAGE_UPLOADED = 12
    UPLOAD_WINDOW = 13
    ACCESS_WINDOW = 14
    BOOTLOADER_REQUEST = 15
    PARAMETER_CHANGED = 16
    BOND_CREATED = 17
    BOND_REMOVED = 18
    USER_DATA_ERASED = 19


@unique
class FaultKind(IntEnum):
    """Kind of a fault (enum fault_kind of include/tessera/fault.h)."""

    NONE = 0
    FATAL_ERROR = 1
    JOB_TOO_LONG = 2
    PING_NOT_ANSWERED = 3
    WATCHDOG_EXPIRY = 4
    CPU_LOCKUP = 5


# Reasons of the fatal errors of Zephyr: enum k_fatal_error_reason (include/zephyr/fatal_types.h)
# and the Cortex-M reasons of enum k_fatal_error_reason_arch (include/zephyr/arch/arm/arch.h).
FATAL_REASONS = {
    0: "CPU exception",
    1: "spurious interrupt",
    2: "stack check failure",
    3: "kernel oops",
    4: "kernel panic or assert",
    16: "memory fault",
    17: "memory fault while stacking",
    18: "memory fault while unstacking",
    19: "memory fault on a data access",
    20: "memory fault on an instruction fetch",
    21: "memory fault while saving the floating-point state",
    22: "bus fault",
    23: "bus fault while stacking",
    24: "bus fault while unstacking",
    25: "precise data bus fault",
    26: "imprecise data bus fault",
    27: "bus fault on an instruction fetch",
    28: "bus fault while saving the floating-point state",
    29: "usage fault",
    30: "division by zero",
    31: "unaligned access",
    32: "stack overflow",
    33: "no coprocessor",
    34: "illegal exception return",
    35: "illegal execution state",
    36: "undefined instruction",
}

# Reset reasons: the RESET_* flags of the hwinfo API of Zephyr (include/zephyr/drivers/hwinfo.h),
# those that the nRF52840 reports.
RESET_CAUSES = {
    0x0001: "pin",
    0x0002: "software",
    0x0004: "brownout",
    0x0008: "power-on",
    0x0010: "watchdog",
    0x0020: "debug",
    0x0080: "wake-up from System OFF",
    0x0100: "CPU lockup",
}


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


class TokenErrorV1(smperror.ErrorV1):
    """Error of the token group, original SMP protocol."""

    _GROUP_ID = TOKEN_GROUP


class TokenErrorV2(group_error_v2(TokenGroupError)):
    """Error of the token group, with the name of a PIN of the wrong length."""

    _GROUP_ID = TOKEN_GROUP

    pin: str | None = None
    """The PIN of the wrong length: "pw1", "pw3" or "rc"."""


class FaultErrorV1(smperror.ErrorV1):
    """Error of the fault group, SMP version 1: the generic MCUmgr error."""

    _GROUP_ID = FAULT_GROUP


class FaultErrorV2(group_error_v2(FaultGroupError)):
    """Error of the fault group, SMP version 2."""

    _GROUP_ID = FAULT_GROUP


class VersionErrorV1(smperror.ErrorV1):
    """Error of the version group, SMP version 1: the generic MCUmgr error."""

    _GROUP_ID = VERSION_GROUP


class VersionErrorV2(group_error_v2(VersionGroupError)):
    """Error of the version group, SMP version 2."""

    _GROUP_ID = VERSION_GROUP


class ParameterErrorV1(smperror.ErrorV1):
    """Error of the parameter group, SMP version 1: the generic MCUmgr error."""

    _GROUP_ID = PARAMETER_GROUP


class ParameterErrorV2(group_error_v2(ParameterGroupError)):
    """Error of the parameter group, with the range of a refused value."""

    _GROUP_ID = PARAMETER_GROUP

    minimum: int | None = None
    """Smallest valid value: OUT_OF_RANGE."""
    maximum: int | None = None
    """Largest valid value: OUT_OF_RANGE."""


class SecurityLogErrorV1(smperror.ErrorV1):
    """Error of the security log group, SMP version 1: the generic MCUmgr error."""

    _GROUP_ID = SECURITY_LOG_GROUP


class SecurityLogErrorV2(group_error_v2(SecurityLogGroupError)):
    """Error of the security log group."""

    _GROUP_ID = SECURITY_LOG_GROUP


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


class TokenStateReadRequest(smpmessage.ReadRequest):
    """Read the state of the first use of the OpenPGP card."""

    _GROUP_ID = TOKEN_GROUP
    _COMMAND_ID = TOKEN_STATE_COMMAND


class TokenStateReadResponse(smpmessage.ReadResponse):
    """The factory state of the card and the status of the last setup request."""

    _GROUP_ID = TOKEN_GROUP
    _COMMAND_ID = TOKEN_STATE_COMMAND

    factory: bool
    """The card is in its factory state: it has no PIN."""
    request: int
    """Status of the last setup request, a value of TokenSetupStatus."""


class TokenSetupWriteRequest(smpmessage.WriteRequest):
    """Set the first PINs of the card; the user confirms on a button."""

    _GROUP_ID = TOKEN_GROUP
    _COMMAND_ID = TOKEN_SETUP_COMMAND

    pw1: str
    """User PIN."""
    pw3: str
    """Admin PIN."""
    rc: str | None = None
    """Resetting code, optional: left out of the request without one."""


class TokenSetupWriteResponse(smpmessage.WriteResponse):
    """The request waits for the user: the response does not wait."""

    _GROUP_ID = TOKEN_GROUP
    _COMMAND_ID = TOKEN_SETUP_COMMAND


class FaultCounter(BaseModel):
    """Faults of a module in consecutive unstable boots."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    module: int
    """Start order of the module."""
    name: str
    """Name of the module, empty for a module that the image lacks."""
    faults: int
    """Number of faults."""


class FaultReport(BaseModel):
    """The last fault: no memory content and no data register."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: int
    """Kind of the fault, a value of FaultKind."""
    module: int | None = None
    """Start order of the module that caused it, left out when no module caused it."""
    name: str | None = None
    """Name of the module, left out for a module that the image lacks."""
    reason: int
    """Fatal errors: reason given by Zephyr, a key of FATAL_REASONS."""
    elapsed: int
    """Supervision faults: time the work item had run, or since the ping, in milliseconds."""
    pc: int
    """Fatal errors on ARM: program counter."""
    lr: int
    """Fatal errors on ARM: link register."""
    xpsr: int
    """Fatal errors on ARM: program status register."""
    uptime: int
    """Time since the start-up of the image, in milliseconds; 0 when found from the reset reason."""
    version: str
    """Version of the image that faulted, major.minor.revision+build."""
    size: int
    """Size of the image that faulted, in bytes."""


class FaultReportReadRequest(smpmessage.ReadRequest):
    """Read the fault report."""

    _GROUP_ID = FAULT_GROUP
    _COMMAND_ID = FAULT_REPORT_COMMAND


class FaultReportReadResponse(smpmessage.ReadResponse):
    """The reset reason of this start-up, the fault counters and the last fault."""

    _GROUP_ID = FAULT_GROUP
    _COMMAND_ID = FAULT_REPORT_COMMAND

    reset: int
    """Reset reason: RESET_* flags, keys of RESET_CAUSES."""
    boot: int
    """Start-ups since the fault record was created."""
    faulted: bool
    """The last fault caused the reset of this start-up."""
    unattributable: int
    """Faults that no module caused, in consecutive unstable boots."""
    counters: list[FaultCounter]
    report: FaultReport | None = None
    """The last fault, if one is recorded."""


class FaultStack(BaseModel):
    """Stack use of a thread, as measured by the supervisor."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    module: int
    """Start order of the module of the queue, FAULT_MODULE_UNATTRIBUTABLE for the supervisor."""
    name: str
    """Name of the module, or "supervisor"."""
    size: int
    """Size of the stack, in bytes."""
    unused: int
    """Least unused space since the start-up, in bytes."""
    low: bool
    """The free space is below the limit of the firmware."""


class FaultStacksReadRequest(smpmessage.ReadRequest):
    """Read a page of the stack uses."""

    _GROUP_ID = FAULT_GROUP
    _COMMAND_ID = FAULT_STACKS_COMMAND

    model_config = ConfigDict(populate_by_name=True)

    first: int | None = Field(default=None, alias="from")
    """Position of the first stack, or left out of the request for the first page."""


class FaultStacksReadResponse(smpmessage.ReadResponse):
    """A page of the stack uses, empty before the boot is stable."""

    _GROUP_ID = FAULT_GROUP
    _COMMAND_ID = FAULT_STACKS_COMMAND

    stacks: list[FaultStack]
    next: int = 0
    """Position of the next page: the read is complete once it is not below count."""
    count: int = 0
    """Number of stacks. 0 from a firmware that answers every stack at once."""


class VersionImage(BaseModel):
    """The version information of an image (struct version_info of include/tessera/version.h)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    image: int
    """Image: a key of VERSION_IMAGES."""
    version: str
    """Version, version.subversion.revision."""
    counter: int
    """Application: its security counter. MCUboot: its firmware version, which b0 checks."""
    date: int
    """Committer date of the commit, in seconds since 1970 (UTC)."""
    commit: int
    """First 32 bits of the commit."""
    branch: str
    """Branch, empty without one."""
    flags: int
    """VERSION_FLAG_ bits."""
    keys: int
    """Signing keys: a key of VERSION_SIGNING_KEYS."""
    hardware: int
    """Hardware revision the image is built for."""


class VersionBootloader(BaseModel):
    """The slots of the bootloader, the one that runs and the version information of its MCUboot."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    slot: int
    """Slot that runs, 0 (S0) or 1 (S1), VERSION_NO_SLOT when none does."""
    valid: list[bool]
    """Whether S0 and S1 hold a bootloader that b0 accepts."""
    versions: list[int]
    """Firmware versions of the MCUboot of S0 and S1, 0 for an empty slot."""
    image: VersionImage | None = None
    """Version information of the MCUboot that runs, left out without one."""


class VersionReadRequest(smpmessage.ReadRequest):
    """Read the version information."""

    _GROUP_ID = VERSION_GROUP
    _COMMAND_ID = VERSION_COMMAND


class VersionReadResponse(smpmessage.ReadResponse):
    """The version information of the application, the hardware revision and the bootloader."""

    _GROUP_ID = VERSION_GROUP
    _COMMAND_ID = VERSION_COMMAND

    application: VersionImage
    hardware: int | None = None
    """Revision of the straps of the board, left out before they are read."""
    bootloader: VersionBootloader | None = None
    """Left out in an image without bootloader (native_sim)."""


# As for PasswordSlotsReadResponse: pydantic looks the member models up by name.
VersionBootloader.model_rebuild(_types_namespace={"VersionImage": VersionImage})
VersionReadResponse.model_rebuild(
    _types_namespace={"VersionImage": VersionImage, "VersionBootloader": VersionBootloader}
)
FaultReportReadResponse.model_rebuild(
    _types_namespace={"FaultCounter": FaultCounter, "FaultReport": FaultReport}
)
FaultStacksReadResponse.model_rebuild(_types_namespace={"FaultStack": FaultStack})


class Parameter(BaseModel):
    """A runtime parameter: its value, default and range."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    """Name of the parameter, with the unit of its value."""
    value: int
    """Value in use."""
    default: int
    """Default of the firmware."""
    minimum: int
    """Smallest valid value."""
    maximum: int
    """Largest valid value."""
    stored: bool
    """A value set on the badge overrides the default."""


class ParametersReadRequest(smpmessage.ReadRequest):
    """List the runtime parameters."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETERS_COMMAND


class ParametersReadResponse(smpmessage.ReadResponse):
    """The runtime parameters, in the order of the firmware."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETERS_COMMAND

    parameters: list[Parameter]


# The annotations are strings: pydantic looks Parameter up in sys.modules, where smpmgr does not
# register its plugins, so it is given here.
ParametersReadResponse.model_rebuild(_types_namespace={"Parameter": Parameter})


class ParameterSetWriteRequest(smpmessage.WriteRequest):
    """Set a runtime parameter."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETER_SET_COMMAND

    name: str
    value: int


class ParameterSetWriteResponse(smpmessage.WriteResponse):
    """The parameter has the value."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETER_SET_COMMAND


class ParameterResetWriteRequest(smpmessage.WriteRequest):
    """Give a runtime parameter, or every one, its default back."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETER_RESET_COMMAND

    name: str | None = None
    """Parameter, or left out of the request for every parameter."""


class ParameterResetWriteResponse(smpmessage.WriteResponse):
    """The parameter, or every one, has its default."""

    _GROUP_ID = PARAMETER_GROUP
    _COMMAND_ID = PARAMETER_RESET_COMMAND


class AccessWindowWriteRequest(smpmessage.WriteRequest):
    """Ask the user to confirm the access window on a button."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_COMMAND


class AccessWindowWriteResponse(smpmessage.WriteResponse):
    """The request waits for the user: the response does not wait."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_COMMAND


class AccessWindowReadRequest(smpmessage.ReadRequest):
    """Read the access window and the status of the last request."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_COMMAND


class AccessWindowReadResponse(smpmessage.ReadResponse):
    """The access window and the status of the last request."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_COMMAND

    open: bool
    """The window is open: the badge runs the commands that need it."""
    request: int
    """Status of the last request, a value of AccessWindowStatus."""


class AccessWindowCloseWriteRequest(smpmessage.WriteRequest):
    """Ask the badge to close the access window."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_CLOSE_COMMAND


class AccessWindowCloseWriteResponse(smpmessage.WriteResponse):
    """The close was handed to the application."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = ACCESS_WINDOW_CLOSE_COMMAND


class UserDataEraseWriteRequest(smpmessage.WriteRequest):
    """Ask the user to confirm the erase of the user data on a button."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = USER_DATA_ERASE_COMMAND


class UserDataEraseWriteResponse(smpmessage.WriteResponse):
    """The request waits for the user: the response does not wait."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = USER_DATA_ERASE_COMMAND


class UserDataEraseReadRequest(smpmessage.ReadRequest):
    """Read the state of the erase of the user data."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = USER_DATA_ERASE_STATE_COMMAND


class UserDataEraseReadResponse(smpmessage.ReadResponse):
    """The status of the last request, the step of the erase and the parts that failed."""

    _GROUP_ID = SYSTEM_GROUP
    _COMMAND_ID = USER_DATA_ERASE_STATE_COMMAND

    request: int
    """Status of the last request, a value of UserDataEraseStatus."""
    step: int
    """Step in progress, a value of UserDataEraseStep."""
    failed: int
    """Failed parts, one bit per entry of USER_DATA_ERASE_PARTS."""


class SecurityLogEventsReadRequest(smpmessage.ReadRequest):
    """Read a page of events of the security log."""

    _GROUP_ID = SECURITY_LOG_GROUP
    _COMMAND_ID = SECURITY_LOG_EVENTS_COMMAND

    model_config = ConfigDict(populate_by_name=True)

    first: int | None = Field(default=None, alias="from")
    """Sequence number of the first event, or left out of the request for the oldest event
    kept."""


class SecurityLogEventsReadResponse(smpmessage.ReadResponse):
    """A page of events, oldest first."""

    _GROUP_ID = SECURITY_LOG_GROUP
    _COMMAND_ID = SECURITY_LOG_EVENTS_COMMAND

    events: list[list[int]]
    """Events, each the list of its fields in the order of SecurityLogEvent."""
    next: int
    """Sequence number of the next page: the read is complete once it is above latest."""
    latest: int
    """Sequence number of the latest event, 0 when the log is empty."""
    healthy: bool
    """No write of the log failed: false while the latest events wait in the RAM of the
    badge."""


class SecurityLogEvent(NamedTuple):
    """An event of the security log. A named tuple: smpmgr does not register its plugins in
    sys.modules, where a dataclass looks its annotations up."""

    sequence: int
    """Number of the event since the log was created, from 1."""
    boot: int
    """Number of the start-up of the badge in which it happened, from 1."""
    uptime: int
    """Seconds since that start-up."""
    time: int
    """Seconds since 1970 (UTC), 0 when the badge did not know the time."""
    type: int
    """A value of SecurityLogEventType."""
    detail: int
    """Detail, by type."""
    count: int
    """Occurrences merged into the event, from 1."""
    value: int
    """First value, by type, of the latest occurrence."""
    value2: int
    """Second value, by type, of the latest occurrence."""

    @classmethod
    def from_fields(cls, fields: list[int]) -> SecurityLogEvent:
        """The event of the list of its fields in a response."""
        expected = len(cls._fields)
        if len(fields) != expected:
            raise ValueError(f"an event has {expected} fields, not {len(fields)}")
        return cls(*fields)


class SecurityLogContent(NamedTuple):
    """The events of a read of the security log, with the state of the log."""

    events: list[SecurityLogEvent]
    """Events, oldest first."""
    latest: int
    """Sequence number of the latest event, 0 when the log is empty."""
    healthy: bool
    """No write of the log failed."""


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


class TokenStateRead(TokenStateReadRequest):
    """Token state read, with its responses for smpclient."""

    _Response = TokenStateReadResponse
    _ErrorV1 = TokenErrorV1
    _ErrorV2 = TokenErrorV2


class TokenSetupWrite(TokenSetupWriteRequest):
    """Token setup request, with its responses for smpclient."""

    _Response = TokenSetupWriteResponse
    _ErrorV1 = TokenErrorV1
    _ErrorV2 = TokenErrorV2


class FaultReportRead(FaultReportReadRequest):
    """Fault report read, with its responses for smpclient."""

    _Response = FaultReportReadResponse
    _ErrorV1 = FaultErrorV1
    _ErrorV2 = FaultErrorV2


class FaultStacksRead(FaultStacksReadRequest):
    """Stack uses read, with its responses for smpclient."""

    _Response = FaultStacksReadResponse
    _ErrorV1 = FaultErrorV1
    _ErrorV2 = FaultErrorV2


class VersionRead(VersionReadRequest):
    """Version information read, with its responses for smpclient."""

    _Response = VersionReadResponse
    _ErrorV1 = VersionErrorV1
    _ErrorV2 = VersionErrorV2


class ParametersRead(ParametersReadRequest):
    """Parameters list, with its responses for smpclient."""

    _Response = ParametersReadResponse
    _ErrorV1 = ParameterErrorV1
    _ErrorV2 = ParameterErrorV2


class ParameterSet(ParameterSetWriteRequest):
    """Parameter set, with its responses for smpclient."""

    _Response = ParameterSetWriteResponse
    _ErrorV1 = ParameterErrorV1
    _ErrorV2 = ParameterErrorV2


class ParameterReset(ParameterResetWriteRequest):
    """Parameter reset, with its responses for smpclient."""

    _Response = ParameterResetWriteResponse
    _ErrorV1 = ParameterErrorV1
    _ErrorV2 = ParameterErrorV2


class AccessWindowWrite(AccessWindowWriteRequest):
    """Access window request, with its responses for smpclient."""

    _Response = AccessWindowWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class AccessWindowRead(AccessWindowReadRequest):
    """Access window read, with its responses for smpclient."""

    _Response = AccessWindowReadResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class AccessWindowClose(AccessWindowCloseWriteRequest):
    """Access window close, with its responses for smpclient."""

    _Response = AccessWindowCloseWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class UserDataEraseWrite(UserDataEraseWriteRequest):
    """Request to erase the user data, with its responses for smpclient."""

    _Response = UserDataEraseWriteResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class UserDataEraseRead(UserDataEraseReadRequest):
    """Read of the state of the erase, with its responses for smpclient."""

    _Response = UserDataEraseReadResponse
    _ErrorV1 = SystemErrorV1
    _ErrorV2 = SystemErrorV2


class SecurityLogEventsRead(SecurityLogEventsReadRequest):
    """Read of a page of events, with its responses for smpclient."""

    _Response = SecurityLogEventsReadResponse
    _ErrorV1 = SecurityLogErrorV1
    _ErrorV2 = SecurityLogErrorV2


app = typer.Typer(
    name="tessera",
    help="Command groups of the Tessera badge: system (100), vCard (101), password (102), "
    "token (103), fault (104), version (105), parameter (106) and security log (107).",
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
token_app = typer.Typer(
    name="token",
    help="The first use of the OpenPGP card (group 103): no default PIN.",
)
app.add_typer(token_app)
fault_app = typer.Typer(
    name="fault",
    help="The fault report and the stack uses (group 104), in every state, Error included.",
)
app.add_typer(fault_app)
parameter_app = typer.Typer(
    name="parameter",
    help="The runtime parameters (group 106): listed in every state, set and reset in Run.",
)
app.add_typer(parameter_app)
access_app = typer.Typer(
    name="access",
    help="The access window (group 100): the security log is read, and the user data erased, only "
    "while the user opened it.",
)
app.add_typer(access_app)
erase_app = typer.Typer(
    name="erase",
    help="The erase of every user data (group 100), requested while the access window is open.",
)
app.add_typer(erase_app)
log_app = typer.Typer(
    name="log",
    help="The security event log (group 107), read while the access window is open.",
)
app.add_typer(log_app)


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
        pin = getattr(response, "pin", None)
        if pin is not None:
            text += f" for {pin}"
        minimum = getattr(response, "minimum", None)
        maximum = getattr(response, "maximum", None)
        if minimum is not None and maximum is not None:
            text += f": the range is {minimum} to {maximum}"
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


def describe_token_state(response: TokenStateReadResponse) -> str:
    """Text of the factory state of the card and of the status of its last setup request."""
    state = "factory state, no PIN" if response.factory else "PINs set"
    try:
        status = TokenSetupStatus(response.request).name.lower().replace("_", " ")
    except ValueError:
        status = str(response.request)
    return f"OpenPGP card: {state}, last setup request: {status}"


def read_token_pins(from_stdin: bool, with_resetting_code: bool) -> dict[str, str]:
    """The first PINs: lines of standard input, or each typed twice at a hidden prompt."""
    names = ["pw1", "pw3"] + (["rc"] if with_resetting_code else [])
    prompts = {"pw1": "User PIN (PW1)", "pw3": "Admin PIN (PW3)", "rc": "Resetting code"}
    if from_stdin:
        return {name: sys.stdin.readline().rstrip("\r\n") for name in names}
    return {
        name: typer.prompt(prompts[name], hide_input=True, confirmation_prompt=True)
        for name in names
    }


def check_token_pins(pins: dict[str, str]) -> str | None:
    """The first PIN out of its limits, as the badge checks them, or None."""
    for name, pin in pins.items():
        size = len(pin.encode("utf-8"))
        if size < TOKEN_PIN_SIZE_MIN[name] or size > TOKEN_PIN_SIZE_MAX:
            return name
    return None


@token_app.command("state")
def token_state(context: typer.Context) -> None:
    """Show whether the OpenPGP card is in its factory state, and the last setup request."""
    response = cast(TokenStateReadResponse, send(context, TokenStateRead()))
    typer.echo(describe_token_state(response))


@token_app.command("setup")
def token_setup(
    context: typer.Context,
    resetting_code: Annotated[
        bool, typer.Option(help="Also set a resetting code, which gives a new PW1 without PW3.")
    ] = False,
    stdin: Annotated[
        bool,
        typer.Option(
            help="Read the PINs from standard input, one per line: PW1, PW3, then the "
            "resetting code."
        ),
    ] = False,
    wait: Annotated[
        bool,
        typer.Option(help="Wait for the answer of the user, and exit with 1 unless confirmed."),
    ] = True,
) -> None:
    """Set the first PINs of the OpenPGP card, which leave its factory state: a short press on a
    button of the badge confirms, a multiple press rejects. Once only: then change the PINs with
    GnuPG."""
    pins = read_token_pins(stdin, resetting_code)
    invalid = check_token_pins(pins)
    if invalid is not None:
        minimum = TOKEN_PIN_SIZE_MIN[invalid]
        typer.echo(
            f"{invalid} must have {minimum} to {TOKEN_PIN_SIZE_MAX} bytes of UTF-8.", err=True
        )
        raise typer.Exit(code=2)
    client = badge_client(context)

    async def request_setup() -> TokenStateReadResponse | None:
        await connect_with_spinner(client)
        refuse_on_error(await smp_request(client, TokenSetupWrite(**pins)))  # type: ignore[arg-type]
        if not wait:
            return None
        typer.echo("Confirm on the badge: a short press on a button (a multiple press rejects)")
        deadline = time.monotonic() + TOKEN_SETUP_WAIT
        while True:
            response = await smp_request(client, TokenStateRead())  # type: ignore[arg-type]
            refuse_on_error(response)
            state = cast(TokenStateReadResponse, response)
            if state.request != TokenSetupStatus.PENDING or time.monotonic() > deadline:
                return state
            await asyncio.sleep(UPLOAD_WINDOW_POLL_INTERVAL)

    state = asyncio.run(request_setup())
    if state is None:
        typer.echo("Setup requested")
        return
    typer.echo(describe_token_state(state))
    if state.factory or state.request != TokenSetupStatus.DONE:
        raise typer.Exit(code=1)


def describe_reset(reset: int) -> str:
    """Text of the RESET_* flags of a reset reason."""
    names = [name for flag, name in RESET_CAUSES.items() if reset & flag]
    others = reset & ~sum(RESET_CAUSES)
    if others:
        names.append(f"0x{others:x}")
    return ", ".join(names) if names else "none (power-on or a soft reset that sets no flag)"


def describe_module(module: int | None, name: str | None) -> str:
    """Text of the module of a fault."""
    if module is None or module == FAULT_MODULE_UNATTRIBUTABLE:
        return "no module (unattributable)"
    return f"module {name} ({module})" if name else f"module {module}, not in this image"


def describe_fault(report: FaultReport) -> str:
    """Text of the last fault."""
    try:
        kind = FaultKind(report.kind).name.lower().replace("_", " ")
    except ValueError:
        kind = f"kind {report.kind}"
    text = f"{kind}, {describe_module(report.module, report.name)}"
    if report.kind == FaultKind.FATAL_ERROR:
        reason = FATAL_REASONS.get(report.reason, "unknown reason")
        text += (
            f", reason {report.reason} ({reason}), pc 0x{report.pc:08x}, lr 0x{report.lr:08x}, "
            f"xpsr 0x{report.xpsr:08x}"
        )
    elif report.kind in (FaultKind.JOB_TOO_LONG, FaultKind.PING_NOT_ANSWERED):
        text += f", after {report.elapsed} ms"
    if report.uptime:
        text += f", {report.uptime} ms after the start-up"
    return f"{text}, image {report.version} ({report.size} bytes)"


def describe_fault_report(response: FaultReportReadResponse) -> list[str]:
    """Lines of text of a fault report."""
    lines = [
        f"Reset reason: {describe_reset(response.reset)}, start-up {response.boot}",
        "Last fault: " + (describe_fault(response.report) if response.report else "none"),
    ]
    if response.report:
        lines.append(
            "The last fault caused this reset"
            if response.faulted
            else "The last fault is from an earlier reset"
        )
    counters = [
        f"{counter.name or counter.module}: {counter.faults}" for counter in response.counters
    ]
    counters.append(f"unattributable: {response.unattributable}")
    lines.append("Faults in consecutive unstable boots: " + ", ".join(counters))
    return lines


async def read_stacks(
    exchange: Callable[[FaultStacksRead], Awaitable[smpmessage.Response]],
) -> list[FaultStack]:
    """Read the stack uses, page after page.

    exchange sends a request and returns its response; an error response ends the command.
    """
    stacks: list[FaultStack] = []
    request = FaultStacksRead()
    for _ in range(FAULT_STACKS_PAGES_MAX):
        response = await exchange(request)
        refuse_on_error(response)
        page = cast(FaultStacksReadResponse, response)
        stacks.extend(page.stacks)
        if page.next >= page.count or not page.stacks:
            break
        request = FaultStacksRead(first=page.next)
    return stacks


def describe_stacks(stacks: list[FaultStack]) -> list[str]:
    """Lines of text of the stack uses."""
    if not stacks:
        return ["Stacks not measured yet: the boot is not stable"]
    return [
        f"{stack.name}: {stack.size - stack.unused} of {stack.size} bytes used, "
        f"{stack.unused} unused" + (" (low)" if stack.low else "")
        for stack in stacks
    ]


@fault_app.command("report")
def fault_report(context: typer.Context) -> None:
    """Show the reset reason, the last fault and the fault counters."""
    response = cast(FaultReportReadResponse, send(context, FaultReportRead()))
    for line in describe_fault_report(response):
        typer.echo(line)


@fault_app.command("stacks")
def fault_stacks(context: typer.Context) -> None:
    """Show the stack uses, as measured by the supervisor once the boot is stable."""
    client = badge_client(context)

    async def read() -> list[FaultStack]:
        await connect_with_spinner(client)

        async def exchange(request: FaultStacksRead) -> smpmessage.Response:
            return await smp_request(client, request)  # type: ignore[arg-type]

        return await read_stacks(exchange)

    for line in describe_stacks(asyncio.run(read())):
        typer.echo(line)


def describe_image(image: VersionImage) -> str:
    """Text of the version information of an image, as the firmware logs it."""
    if image.image == VERSION_IMAGE_APPLICATION:
        text = f"application {image.version}"
    else:
        slot = "S1" if image.image == VERSION_IMAGE_MCUBOOT_S1 else "S0"
        text = f"MCUboot {slot} version {image.counter}, built with {image.version}"
    if image.flags & VERSION_FLAG_NO_COMMIT:
        text += ", no commit"
    else:
        day = datetime.datetime.fromtimestamp(image.date, datetime.UTC).date()
        text += f", commit {image.commit:08x} of {day}"
    text += f", branch {image.branch or 'none'}"
    text += ", release" if image.flags & VERSION_FLAG_RELEASE else ", debug"
    text += ", changes not committed" if image.flags & VERSION_FLAG_DIRTY else ", no changes"
    text += ", " + VERSION_SIGNING_KEYS.get(image.keys, "unknown keys")
    return f"{text}, hardware revision {image.hardware}"


def describe_slot(bootloader: VersionBootloader, slot: int) -> str:
    """Text of one slot of the bootloader."""
    if bootloader.versions[slot] == 0:
        return f"{BOOTLOADER_SLOT_NAMES[slot]} empty"
    text = f"{BOOTLOADER_SLOT_NAMES[slot]} version {bootloader.versions[slot]}"
    return text if bootloader.valid[slot] else text + ", invalidated"


def describe_version(response: VersionReadResponse) -> list[str]:
    """Lines of text of the version information."""
    lines = [f"Firmware: {describe_image(response.application)}"]
    lines.append(
        "Hardware revision: "
        + (str(response.hardware) if response.hardware is not None else "not read yet")
    )
    bootloader = response.bootloader
    if bootloader is None:
        lines.append("Bootloader: none")
        return lines
    slots = ", ".join(describe_slot(bootloader, slot) for slot in range(len(bootloader.versions)))
    if bootloader.slot == VERSION_NO_SLOT:
        lines.append(f"Bootloader slots: {slots}; none runs")
        return lines
    other = BOOTLOADER_SLOT_NAMES[1 - bootloader.slot]
    lines.append(f"Bootloader slots: {slots}; {BOOTLOADER_SLOT_NAMES[bootloader.slot]} runs")
    lines.append(
        "Bootloader: "
        + (describe_image(bootloader.image) if bootloader.image else "no version information")
    )
    lines.append(f"An MCUboot update is the variant for {other}, the slot that does not run")
    return lines


@app.command("version")
def version(context: typer.Context) -> None:
    """Show the version information of the firmware, the hardware revision and the bootloader."""
    response = cast(VersionReadResponse, send(context, VersionRead()))
    for line in describe_version(response):
        typer.echo(line)


def describe_parameter(parameter: Parameter) -> str:
    """Text of a parameter: its value, where it comes from, its default and range."""
    origin = "set on the badge" if parameter.stored else "default"
    return (
        f"{parameter.name}: {parameter.value} ({origin}), default {parameter.default}, "
        f"range {parameter.minimum} to {parameter.maximum}"
    )


@parameter_app.command("list")
def parameter_list(context: typer.Context) -> None:
    """List the runtime parameters: value, default and range of each."""
    response = cast(ParametersReadResponse, send(context, ParametersRead()))
    for parameter in response.parameters:
        typer.echo(describe_parameter(parameter))


@parameter_app.command("set")
def parameter_set(
    context: typer.Context,
    name: Annotated[str, typer.Argument(help="Name of the parameter, as listed.")],
    value: Annotated[int, typer.Argument(help="New value, within the range of the parameter.")],
) -> None:
    """Set a runtime parameter. The badge keeps it across resets and power losses."""
    send(context, ParameterSet(name=name, value=value))
    typer.echo(f"{name} set to {value}")


@parameter_app.command("reset")
def parameter_reset(
    context: typer.Context,
    name: Annotated[
        str | None, typer.Argument(help="Name of the parameter; every parameter without it.")
    ] = None,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for a confirmation.")] = False,
) -> None:
    """Give a runtime parameter, or every one, its default back."""
    if name is None and not yes:
        typer.confirm("Give every parameter its default back?", abort=True)
    send(context, ParameterReset(name=name))
    typer.echo(f"{name} has its default" if name is not None else "Every parameter has its default")


def describe_access_window(response: AccessWindowReadResponse) -> str:
    """Text of the access window and of the status of its last request."""
    window = "open" if response.open else "closed"
    try:
        status = AccessWindowStatus(response.request).name.lower().replace("_", " ")
    except ValueError:
        status = str(response.request)
    return f"Access window {window}, last request: {status}"


@access_app.command("open")
def access_open(
    context: typer.Context,
    wait: Annotated[
        bool,
        typer.Option(help="Wait for the answer of the user, and exit with 1 unless confirmed."),
    ] = True,
) -> None:
    """Ask the user to open the access window: a short press on a button of the badge confirms,
    a multiple press rejects."""
    client = badge_client(context)

    async def request_window() -> AccessWindowReadResponse | None:
        await connect_with_spinner(client)
        refuse_on_error(await smp_request(client, AccessWindowWrite()))  # type: ignore[arg-type]
        if not wait:
            return None
        typer.echo("Confirm on the badge: a short press on a button (a multiple press rejects)")
        deadline = time.monotonic() + ACCESS_WINDOW_WAIT
        while True:
            response = await smp_request(client, AccessWindowRead())  # type: ignore[arg-type]
            refuse_on_error(response)
            state = cast(AccessWindowReadResponse, response)
            if state.request != AccessWindowStatus.PENDING or time.monotonic() > deadline:
                return state
            await asyncio.sleep(UPLOAD_WINDOW_POLL_INTERVAL)

    state = asyncio.run(request_window())
    if state is None:
        typer.echo("Access window requested")
        return
    typer.echo(describe_access_window(state))
    if not state.open or state.request != AccessWindowStatus.CONFIRMED:
        raise typer.Exit(code=1)


@access_app.command("status")
def access_status(context: typer.Context) -> None:
    """Show whether the access window is open, and the status of its last request."""
    response = cast(AccessWindowReadResponse, send(context, AccessWindowRead()))
    typer.echo(describe_access_window(response))


@access_app.command("close")
def access_close(context: typer.Context) -> None:
    """Close the access window before its timeout."""
    send(context, AccessWindowClose())
    typer.echo("Access window closed")


def describe_erase_parts(parts: int) -> str:
    """Names of the parts of a mask of failed parts."""
    return ", ".join(name for bit, name in enumerate(USER_DATA_ERASE_PARTS) if parts & (1 << bit))


def describe_user_data_erase(response: UserDataEraseReadResponse) -> str:
    """Text of the state of the erase of the user data."""
    try:
        status = UserDataEraseStatus(response.request).name.lower().replace("_", " ")
    except ValueError:
        status = str(response.request)
    text = f"last request: {status}"
    if response.step == UserDataEraseStep.COMPLETED:
        return f"User data erased, the badge restarts; {text}"
    if response.step != UserDataEraseStep.NONE:
        return f"Erase in progress, step {response.step} of {len(UserDataEraseStep) - 2}; {text}"
    if response.failed == USER_DATA_ERASE_PARTS_ALL:
        return f"Erase not started, nothing erased; {text}"
    if response.failed != 0:
        return f"Erase incomplete, not erased: {describe_erase_parts(response.failed)}; {text}"
    return f"No erase in progress; {text}"


async def follow_erase(
    exchange: Callable[[UserDataEraseRead], Awaitable[smpmessage.Response]],
    interval: float = USER_DATA_ERASE_POLL_INTERVAL,
) -> UserDataEraseReadResponse:
    """Read the state of a requested erase until it ends, and return the last state: the request
    not confirmed, the completed step, or the failed parts of an erase that left data.

    The badge announces the confirmation just before the first step: until then, the failed parts
    are those of an earlier erase. They count once two reads in a row give them.
    """
    deadline = time.monotonic() + USER_DATA_ERASE_CONFIRMATION_WAIT
    previous: UserDataEraseReadResponse | None = None
    while True:
        response = await exchange(UserDataEraseRead())
        refuse_on_error(response)
        state = cast(UserDataEraseReadResponse, response)
        confirmed = state.request == UserDataEraseStatus.CONFIRMED
        if not confirmed and state.request != UserDataEraseStatus.PENDING:
            return state
        if confirmed:
            if previous is None or previous.request != UserDataEraseStatus.CONFIRMED:
                deadline = time.monotonic() + USER_DATA_ERASE_WAIT
            elif (
                state.step == UserDataEraseStep.NONE
                and previous.step == UserDataEraseStep.NONE
                and state.failed != 0
            ):
                return state
            if state.step == UserDataEraseStep.COMPLETED:
                return state
        if time.monotonic() > deadline:
            return state
        previous = state
        await asyncio.sleep(interval)


@erase_app.command("request")
def erase_request(
    context: typer.Context,
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for a confirmation.")] = False,
    wait: Annotated[
        bool,
        typer.Option(help="Wait for the end, and exit with 1 unless every part is erased."),
    ] = True,
) -> None:
    """Erase every user data of the badge, which then restarts in its factory default state. Needs
    the access window open. A short press on a button of the badge confirms, a multiple press
    rejects."""
    if not yes:
        typer.confirm("Erase every user data of the badge? There is no way back", abort=True)
    client = badge_client(context)

    async def exchange(request: smpmessage.Request) -> smpmessage.Response:
        return await smp_request(client, request)  # type: ignore[arg-type]

    async def request_erase() -> UserDataEraseReadResponse | None:
        await connect_with_spinner(client)
        refuse_on_error(await exchange(UserDataEraseWrite()))
        if not wait:
            return None
        typer.echo("Confirm on the badge: a short press on a button (a multiple press rejects)")
        return await follow_erase(exchange)

    state = asyncio.run(request_erase())
    if state is None:
        typer.echo("Erase of the user data requested")
        return
    typer.echo(describe_user_data_erase(state))
    if state.step != UserDataEraseStep.COMPLETED:
        raise typer.Exit(code=1)


@erase_app.command("status")
def erase_status(context: typer.Context) -> None:
    """Show the step of the erase of the user data, the parts that it could not erase, and the
    status of its last request."""
    response = cast(UserDataEraseReadResponse, send(context, UserDataEraseRead()))
    typer.echo(describe_user_data_erase(response))


def describe_version_number(version: int) -> str:
    """Text of a version of an event: major.minor.revision in 8, 8 and 16 bits."""
    return f"{version >> 24}.{(version >> 16) & 0xFF}.{version & 0xFFFF}"


def describe_value(names: dict[int, str], value: int) -> str:
    """Text of a value of a catalog table, or its number when the table does not have it."""
    return names.get(value, f"value {value}")


def describe_parameter_name(identifier: int) -> str:
    """Name of a runtime parameter by its identifier, or the identifier if the plugin does not
    know it."""
    return PARAMETER_NAMES[identifier] if identifier < len(PARAMETER_NAMES) else str(identifier)


def describe_event(event: SecurityLogEvent) -> str:
    """Text of what an event of the security log tells, without its time."""
    detail, value, value2 = event.detail, event.value, event.value2
    kind = SecurityLogEventType
    match event.type:
        case kind.EVENTS_SUPPRESSED:
            return (
                f"events not recorded: {value} above the write rate, {value2} lost before the log"
            )
        case kind.PIN_SETUP:
            return "token PIN setup " + describe_value(SECURITY_LOG_OUTCOMES, detail)
        case kind.PIN_WRONG:
            return f"wrong {describe_value(SECURITY_LOG_PINS, detail)}, {value} retries left"
        case kind.PIN_BLOCKED:
            return f"{describe_value(SECURITY_LOG_PINS, detail)} blocked " + describe_value(
                SECURITY_LOG_PIN_BLOCKS, value
            )
        case kind.PIN_CHANGED:
            return f"{describe_value(SECURITY_LOG_PINS, detail)} " + describe_value(
                SECURITY_LOG_PIN_CHANGES, value
            )
        case kind.FACTORY_RESET:
            return (
                f"factory reset of the {describe_value(SECURITY_LOG_FUNCTIONS, detail)}: "
                + describe_value(SECURITY_LOG_FACTORY_RESET_STEPS, value)
            )
        case kind.VCARD_CHANGED:
            return "vCard " + describe_value(SECURITY_LOG_CHANGES, detail)
        case kind.PASSWORD_CHANGED:
            slot = "every password" if detail == SECURITY_LOG_ALL_SLOTS else f"password {detail}"
            return f"{slot} {describe_value(SECURITY_LOG_CHANGES, value)}"
        case kind.FIRMWARE_INSTALLED:
            return (
                f"firmware {describe_version_number(value)} installed "
                f"({describe_value(SECURITY_LOG_INSTALLATIONS, detail)}), "
                f"after {describe_version_number(value2)}"
            )
        case kind.UPDATE_REVERTED:
            reverted = (
                f"update {describe_version_number(value)}"
                if detail == SECURITY_LOG_VERSION_KNOWN
                else "update"
            )
            return f"{reverted} reverted by the bootloader, {describe_version_number(value2)} runs"
        case kind.UPDATE_REFUSED:
            return (
                f"update {describe_version_number(value)} refused by the bootloader, "
                f"{describe_version_number(value2)} runs"
            )
        case kind.IMAGE_UPLOADED:
            return f"image {describe_version_number(value)} uploaded"
        case kind.UPLOAD_WINDOW:
            return "upload window request " + describe_value(SECURITY_LOG_OUTCOMES, detail)
        case kind.ACCESS_WINDOW:
            return "access window request " + describe_value(SECURITY_LOG_OUTCOMES, detail)
        case kind.BOOTLOADER_REQUEST:
            return "bootloader request accepted"
        case kind.PARAMETER_CHANGED:
            return (
                f"parameter {describe_parameter_name(detail)} "
                f"{describe_value(SECURITY_LOG_PARAMETER_CHANGES, value2)} {value}"
            )
        case kind.BOND_CREATED:
            return "BLE bond created"
        case kind.BOND_REMOVED:
            return "BLE bond removed"
        case kind.USER_DATA_ERASED:
            if detail != 0:
                return f"user data erased, except: {describe_erase_parts(detail)}"
            return "user data erased"
        case _:
            return f"event of type {event.type}, detail {detail}, values {value} and {value2}"


def describe_security_log_event(event: SecurityLogEvent) -> str:
    """Text of an event of the security log: its number, its time and what it tells."""
    text = f"{event.sequence}: start-up {event.boot}, {event.uptime} s"
    if event.time:
        moment = datetime.datetime.fromtimestamp(event.time, datetime.UTC)
        text += f" ({moment.isoformat(timespec='seconds')})"
    text += f": {describe_event(event)}"
    if event.count > 1:
        text += f" ({event.count} times)"
    return text


async def read_events(
    exchange: Callable[[SecurityLogEventsRead], Awaitable[smpmessage.Response]],
    first: int | None,
) -> SecurityLogContent:
    """Read the events of the security log from a sequence number on, page after page.

    exchange sends a request and returns its response; an error response ends the command.
    """
    events: list[SecurityLogEvent] = []
    request = SecurityLogEventsRead() if first is None else SecurityLogEventsRead(first=first)
    for _ in range(SECURITY_LOG_PAGES_MAX):
        response = await exchange(request)
        refuse_on_error(response)
        page = cast(SecurityLogEventsReadResponse, response)
        events.extend(SecurityLogEvent.from_fields(fields) for fields in page.events)
        if page.next > page.latest or not page.events:
            break
        request = SecurityLogEventsRead(first=page.next)
    return SecurityLogContent(events=events, latest=page.latest, healthy=page.healthy)


@log_app.command("read")
def log_read(
    context: typer.Context,
    first: Annotated[
        int | None,
        typer.Option(
            "--from", help="Sequence number of the first event; the oldest event kept without it."
        ),
    ] = None,
    json_file: Annotated[
        Path | None,
        typer.Option(
            "--json",
            help="Write the events to this file as JSON, with their fields, instead of showing "
            "them.",
        ),
    ] = None,
) -> None:
    """Show the events of the security log, oldest first. Needs the access window open."""
    client = badge_client(context)

    async def read() -> SecurityLogContent:
        await connect_with_spinner(client)

        async def exchange(request: SecurityLogEventsRead) -> smpmessage.Response:
            return await smp_request(client, request)  # type: ignore[arg-type]

        return await read_events(exchange, first)

    content = asyncio.run(read())
    if json_file is not None:
        document = {
            "events": [
                event._asdict() | {"description": describe_event(event)} for event in content.events
            ],
            "latest": content.latest,
            "healthy": content.healthy,
        }
        json_file.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        typer.echo(f"{len(content.events)} events written to {json_file}")
        return
    for event in content.events:
        typer.echo(describe_security_log_event(event))
    if not content.events:
        typer.echo("No events")
    if not content.healthy:
        typer.echo("A write of the log failed: the latest events wait in the RAM of the badge")
