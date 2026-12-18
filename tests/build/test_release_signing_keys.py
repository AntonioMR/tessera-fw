# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the signing keys of the release build.

The key check of the sysbuild extension (sysbuild/CMakeLists.txt, scripts/check_signing_keys.py)
records the keys of the configuration in signing_keys.json of the build directory. The checks hold
for a release with the development keys, as CI builds it, and for a production release.
"""

import json

import pytest

# Roles of the keys, in the order of the record: b0 signs MCUboot and provisions two reserve keys,
# MCUboot verifies the application with three keys
KEY_ROLES = [
    "b0 signing key",
    "b0 public key 1",
    "b0 public key 2",
    "MCUboot signing key",
    "MCUboot verification key 0",
    "MCUboot verification key 1",
    "MCUboot verification key 2",
]


@pytest.fixture(scope="session")
def signing_keys_record(release_build) -> dict:
    """The record of the key check of the release build."""
    path = release_build / "signing_keys.json"
    if not path.is_file():
        pytest.fail(f"{path} not found: the signing keys of the build were not checked")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.verifies("FW-19")
def test_signing_keys_were_checked_as_a_release(signing_keys_record):
    assert signing_keys_record["build_type"] == "release"


@pytest.mark.verifies("FW-19")
def test_release_does_not_mix_development_keys_with_other_keys(signing_keys_record):
    classes = {key["class"] for key in signing_keys_record["keys"]}
    expected = {"development"} if signing_keys_record["verdict"] == "development" else {"other"}
    assert classes == expected


@pytest.mark.verifies("FW-19", "FW-24")
def test_every_key_of_the_boot_chain_is_configured(signing_keys_record):
    assert [key["role"] for key in signing_keys_record["keys"]] == KEY_ROLES


@pytest.mark.verifies("FW-24")
def test_application_is_signed_with_a_verification_key_of_mcuboot(signing_keys_record):
    keys = {key["role"]: key["public_key_sha256"] for key in signing_keys_record["keys"]}
    verification = {
        value for role, value in keys.items() if role.startswith("MCUboot verification")
    }
    assert keys["MCUboot signing key"] in verification
