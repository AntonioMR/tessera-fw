#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""FIDO2 client of the security key, for the end-to-end tests over USB/IP (tests/usbip/).

Sends CTAP 2.1 commands with python-fido2 to the hidraw node of the security key and prints one
JSON object on standard output. The script verifies every attestation and every signature of an
assertion with the public key of its credential. A PIN comes on standard input, never in the
arguments.

Commands:
  info              GetInfo
  set-pin           ClientPIN setPIN, the new PIN on standard input
  register          MakeCredential for --relying-party, with --user-id and --user-name, and
                    optionally --resident (discoverable), --pin (user verified with the PIN),
                    --hmac-secret, --cred-protect LEVEL
  authenticate      GetAssertion for --relying-party, then GetNextAssertion for the next
                    credentials: --credential ID for each one of the allow list (none: the
                    discoverable credentials), --public-key ID:KEY for each key that verifies a
                    signature, and optionally --pin, --hmac-salt SALT (one or two)
  credentials       authenticatorCredentialManagement with the PIN: the number of credentials,
                    the room left, the relying parties and their credentials; with --delete ID,
                    after the deletion of a credential
  reset             authenticatorReset

Binary values are hexadecimal: credential IDs, public keys (CBOR COSE keys), user IDs, salts.
--pin-protocol selects the PIN/UV protocol (default 2). register, authenticate and reset wait
for the user presence on the badge.

Exit status: 0 with the result of the command; 1 when the badge answers an error status, with
{"error": NAME, "code": STATUS}; 2 when a verification fails, with {"error": "verification
failed", "reason": TEXT}.

Runs with the test venv of the development image, for example:
    test-python scripts/fido2_client.py --device /dev/hidraw5 info
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import hashlib
import json
import os
import sys
from collections.abc import Callable, Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fido2 import cbor
from fido2.attestation import Attestation, AttestationType
from fido2.attestation.base import InvalidAttestation
from fido2.cose import ES256, CoseKey
from fido2.ctap import CtapError
from fido2.ctap2 import CredentialManagement, Ctap2
from fido2.ctap2.pin import ClientPin, PinProtocol, PinProtocolV1, PinProtocolV2
from fido2.hid import open_device
from fido2.webauthn import Aaguid

PIN_PROTOCOLS: dict[int, type[PinProtocol]] = {1: PinProtocolV1, 2: PinProtocolV2}
DEFAULT_PIN_PROTOCOL = 2
PUBLIC_KEY = "public-key"
HMAC_SECRET = "hmac-secret"
CRED_PROTECT = "credProtect"
# Keys of the hmac-secret input of GetAssertion (CTAP 2.1, section 12.5).
HMAC_SECRET_KEY_AGREEMENT = 1
HMAC_SECRET_SALT_ENCRYPTED = 2
HMAC_SECRET_SALT_AUTHENTICATION = 3
HMAC_SECRET_PIN_PROTOCOL = 4
# Keys of an ES256 COSE key: the coordinates of its point.
COSE_KEY_X = -2
COSE_KEY_Y = -3
CHALLENGE_SIZE = 32
# Types of the client data of WebAuthn.
CLIENT_DATA_CREATE = "webauthn.create"
CLIENT_DATA_GET = "webauthn.get"
EXIT_CTAP_ERROR = 1
EXIT_VERIFICATION_FAILED = 2

Result = dict[str, Any]


class VerificationFailedError(Exception):
    """An attestation or a signature that the public key of its credential does not verify."""


def json_value(value: Any) -> Any:
    """A value of python-fido2 as JSON: an AAGUID as text, other bytes in hexadecimal, maps and
    lists element by element."""
    if isinstance(value, Aaguid):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(key): json_value(item) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [json_value(item) for item in value]
    return value


def client_data_hash(client_data_type: str, relying_party: str) -> bytes:
    """SHA-256 of the client data of a WebAuthn ceremony on the origin of the relying party, with
    a new challenge."""
    challenge = base64.urlsafe_b64encode(os.urandom(CHALLENGE_SIZE)).rstrip(b"=").decode()
    client_data = {
        "type": client_data_type,
        "challenge": challenge,
        "origin": f"https://{relying_party}",
    }
    return hashlib.sha256(json.dumps(client_data, separators=(",", ":")).encode()).digest()


def read_pin() -> str:
    """The PIN, on the first line of standard input."""
    pin = sys.stdin.readline().rstrip("\n")
    if not pin:
        sys.exit("no PIN on standard input")
    return pin


def pin_protocol(arguments: argparse.Namespace) -> PinProtocol:
    """The PIN/UV protocol of the arguments."""
    return PIN_PROTOCOLS[arguments.pin_protocol]()


def pin_token(
    ctap: Ctap2,
    protocol: PinProtocol,
    permissions: ClientPin.PERMISSION,
    relying_party: str | None = None,
) -> bytes:
    """A pinUvAuthToken with the permissions, from the PIN on standard input."""
    return ClientPin(ctap, protocol).get_pin_token(read_pin(), permissions, relying_party)


def public_key_pem(public_key: CoseKey) -> str:
    """An ES256 COSE key in PEM, as the libfido2 tools read it."""
    numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(public_key[COSE_KEY_X], "big"),
        int.from_bytes(public_key[COSE_KEY_Y], "big"),
        ec.SECP256R1(),
    )
    return (
        numbers.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()
    )


def parse_public_key(text: str) -> tuple[bytes, CoseKey]:
    """A --public-key argument, ID:KEY: the credential ID and its COSE key."""
    credential, _, key = text.partition(":")
    return bytes.fromhex(credential), CoseKey.parse(cbor.decode(bytes.fromhex(key)))


def info(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """GetInfo: every member that the badge sent."""
    return {
        field.name: json_value(getattr(ctap.info, field.name))
        for field in dataclasses.fields(ctap.info)
        if getattr(ctap.info, field.name) is not None
    }


def set_pin(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """ClientPIN setPIN; then the retries left."""
    client_pin = ClientPin(ctap, pin_protocol(arguments))
    client_pin.set_pin(read_pin())
    retries, _ = client_pin.get_pin_retries()
    return {"retries": retries}


def register(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """MakeCredential; the self attestation is verified with the new public key."""
    protocol = pin_protocol(arguments)
    hash_of_client_data = client_data_hash(CLIENT_DATA_CREATE, arguments.relying_party)
    extensions: dict[str, Any] = {}
    if arguments.hmac_secret:
        extensions[HMAC_SECRET] = True
    if arguments.cred_protect is not None:
        extensions[CRED_PROTECT] = arguments.cred_protect
    pin_uv_param = None
    pin_uv_protocol = None
    if arguments.pin:
        token = pin_token(
            ctap, protocol, ClientPin.PERMISSION.MAKE_CREDENTIAL, arguments.relying_party
        )
        pin_uv_param = protocol.authenticate(token, hash_of_client_data)
        pin_uv_protocol = protocol.VERSION
    response = ctap.make_credential(
        hash_of_client_data,
        {"id": arguments.relying_party, "name": arguments.relying_party},
        {
            "id": bytes.fromhex(arguments.user_id),
            "name": arguments.user_name,
            "displayName": arguments.user_name,
        },
        [{"type": PUBLIC_KEY, "alg": ES256.ALGORITHM}],
        extensions=extensions or None,
        options={"rk": True} if arguments.resident else None,
        pin_uv_param=pin_uv_param,
        pin_uv_protocol=pin_uv_protocol,
    )
    try:
        attestation = Attestation.for_type(response.fmt)().verify(
            response.att_stmt, response.auth_data, hash_of_client_data
        )
    except InvalidAttestation as error:
        raise VerificationFailedError(f"attestation: {error!r}") from error
    if attestation.attestation_type != AttestationType.SELF:
        raise VerificationFailedError(f"attestation type {attestation.attestation_type.name}")
    authenticator_data = response.auth_data
    credential_data = authenticator_data.credential_data
    return {
        "credential": credential_data.credential_id.hex(),
        "public_key": cbor.encode(credential_data.public_key).hex(),
        "public_key_pem": public_key_pem(credential_data.public_key),
        "format": response.fmt,
        "attestation": attestation.attestation_type.name,
        "aaguid": str(credential_data.aaguid),
        "user_present": authenticator_data.is_user_present(),
        "user_verified": authenticator_data.is_user_verified(),
        "counter": authenticator_data.counter,
        "extensions": json_value(authenticator_data.extensions or {}),
    }


def authenticate(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """GetAssertion, then GetNextAssertion for the next credentials; every signature is verified
    with the public key of its credential."""
    protocol = pin_protocol(arguments)
    hash_of_client_data = client_data_hash(CLIENT_DATA_GET, arguments.relying_party)
    public_keys = dict(parse_public_key(text) for text in arguments.public_key)
    allow_list = [
        {"type": PUBLIC_KEY, "id": bytes.fromhex(credential)} for credential in arguments.credential
    ]
    pin_uv_param = None
    pin_uv_protocol = None
    if arguments.pin:
        token = pin_token(
            ctap, protocol, ClientPin.PERMISSION.GET_ASSERTION, arguments.relying_party
        )
        pin_uv_param = protocol.authenticate(token, hash_of_client_data)
        pin_uv_protocol = protocol.VERSION
    extensions = None
    shared_secret = None
    if arguments.hmac_salt:
        # As the hmac-secret extension of python-fido2: a shared secret of its own, from the key
        # agreement of ClientPIN, encrypts and authenticates the salts.
        key_agreement, shared_secret = ClientPin(ctap, protocol)._get_shared_secret()
        salts = b"".join(bytes.fromhex(salt) for salt in arguments.hmac_salt)
        salts_encrypted = protocol.encrypt(shared_secret, salts)
        extensions = {
            HMAC_SECRET: {
                HMAC_SECRET_KEY_AGREEMENT: key_agreement,
                HMAC_SECRET_SALT_ENCRYPTED: salts_encrypted,
                HMAC_SECRET_SALT_AUTHENTICATION: protocol.authenticate(
                    shared_secret, salts_encrypted
                ),
                HMAC_SECRET_PIN_PROTOCOL: protocol.VERSION,
            }
        }
    responses = ctap.get_assertions(
        arguments.relying_party,
        hash_of_client_data,
        allow_list or None,
        extensions,
        None,
        pin_uv_param,
        pin_uv_protocol,
    )
    assertions = []
    for response in responses:
        credential = response.credential["id"]
        if credential not in public_keys:
            raise VerificationFailedError(f"no public key for the credential {credential.hex()}")
        try:
            response.verify(hash_of_client_data, public_keys[credential])
        except InvalidSignature as error:
            raise VerificationFailedError(f"signature of {credential.hex()}") from error
        authenticator_data = response.auth_data
        hmac_output = (authenticator_data.extensions or {}).get(HMAC_SECRET)
        assertions.append(
            {
                "credential": credential.hex(),
                "user": json_value(response.user),
                "user_present": authenticator_data.is_user_present(),
                "user_verified": authenticator_data.is_user_verified(),
                "counter": authenticator_data.counter,
                "number_of_credentials": response.number_of_credentials,
                "hmac_secret": (
                    protocol.decrypt(shared_secret, hmac_output).hex()
                    if hmac_output is not None and shared_secret is not None
                    else None
                ),
            }
        )
    return {"assertions": assertions}


def credentials(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """authenticatorCredentialManagement: the deletion of a credential first, if asked, then the
    metadata and the credentials of each relying party."""
    protocol = pin_protocol(arguments)
    management = CredentialManagement(
        ctap, protocol, pin_token(ctap, protocol, ClientPin.PERMISSION.CREDENTIAL_MGMT)
    )
    if arguments.delete is not None:
        management.delete_cred({"type": PUBLIC_KEY, "id": bytes.fromhex(arguments.delete)})
    metadata = management.get_metadata()
    existing = metadata[CredentialManagement.RESULT.EXISTING_CRED_COUNT]
    relying_parties = []
    # Without a credential, enumerateRPsBegin answers NO_CREDENTIALS.
    for relying_party in management.enumerate_rps() if existing > 0 else []:
        listed = management.enumerate_creds(relying_party[CredentialManagement.RESULT.RP_ID_HASH])
        relying_parties.append(
            {
                "id": relying_party[CredentialManagement.RESULT.RP]["id"],
                "credentials": [
                    {
                        "credential": entry[CredentialManagement.RESULT.CREDENTIAL_ID]["id"].hex(),
                        "user": json_value(entry[CredentialManagement.RESULT.USER]),
                        "cred_protect": entry.get(CredentialManagement.RESULT.CRED_PROTECT),
                    }
                    for entry in listed
                ],
            }
        )
    return {
        "existing": existing,
        "remaining": metadata[CredentialManagement.RESULT.MAX_REMAINING_COUNT],
        "relying_parties": relying_parties,
    }


def reset(ctap: Ctap2, arguments: argparse.Namespace) -> Result:
    """authenticatorReset."""
    ctap.reset()
    return {"reset": True}


COMMANDS: dict[str, Callable[[Ctap2, argparse.Namespace], Result]] = {
    "info": info,
    "set-pin": set_pin,
    "register": register,
    "authenticate": authenticate,
    "credentials": credentials,
    "reset": reset,
}


def parse_arguments() -> argparse.Namespace:
    """The command line."""
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--device", required=True, help="hidraw node, for example /dev/hidraw5")
    parser.add_argument(
        "--pin-protocol", type=int, choices=sorted(PIN_PROTOCOLS), default=DEFAULT_PIN_PROTOCOL
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("info")
    commands.add_parser("set-pin")
    registration = commands.add_parser("register")
    registration.add_argument("--relying-party", required=True)
    registration.add_argument("--user-id", required=True, help="hexadecimal")
    registration.add_argument("--user-name", required=True)
    registration.add_argument("--resident", action="store_true")
    registration.add_argument("--pin", action="store_true")
    registration.add_argument("--hmac-secret", action="store_true")
    registration.add_argument("--cred-protect", type=int)
    authentication = commands.add_parser("authenticate")
    authentication.add_argument("--relying-party", required=True)
    authentication.add_argument("--credential", action="append", default=[])
    authentication.add_argument("--public-key", action="append", default=[], help="ID:KEY")
    authentication.add_argument("--pin", action="store_true")
    authentication.add_argument("--hmac-salt", action="append", default=[])
    management = commands.add_parser("credentials")
    management.add_argument("--delete", help="credential ID")
    commands.add_parser("reset")
    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()
    device = open_device(arguments.device)
    try:
        result = COMMANDS[arguments.command](Ctap2(device), arguments)
    except CtapError as error:
        print(json.dumps({"error": getattr(error.code, "name", "UNKNOWN"), "code": error.code}))
        return EXIT_CTAP_ERROR
    except VerificationFailedError as error:
        print(json.dumps({"error": "verification failed", "reason": str(error)}))
        return EXIT_VERIFICATION_FAILED
    finally:
        device.close()
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
