# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/build_production.py: the steps that do not build."""

import hashlib
import json
import struct
import subprocess

import pytest

# Addresses of the slots S0 and S1 in the provision data of the tests
S0_ADDRESS = 0x8000
S1_ADDRESS = 0x1C000
# Address of the provision data
PROVISION_ADDRESS = 0x7000
INVALIDATION_TOKEN = 0x50FAFFFF


def git(directory, *arguments):
    """Run git in a directory of the tests."""
    subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org", *arguments],
        cwd=directory,
        check=True,
        capture_output=True,
    )


@pytest.fixture
def checkout(tmp_path):
    """A git repository with one commit."""
    directory = tmp_path / "checkout"
    directory.mkdir()
    git(directory, "init", "-q")
    (directory / "README.md").write_text("badge\n", encoding="utf-8")
    git(directory, "add", "README.md")
    git(directory, "commit", "-q", "-m", "first")
    return directory


def write_provision(production_build, path, public_keys):
    """An app_provision.hex with the hashes of the public keys, as the SDK writes it."""
    from intelhex import IntelHex

    data = struct.pack("<III", S0_ADDRESS, S1_ADDRESS, len(public_keys))
    for index, public_key in enumerate(public_keys):
        data += struct.pack("<I", INVALIDATION_TOKEN | (index << 24))
        data += hashlib.sha256(production_build.public_key_point(public_key)).digest()[:16]
    image = IntelHex()
    image.puts(PROVISION_ADDRESS, data)
    image.write_hex_file(str(path))


@pytest.mark.verifies("FW-19")
def test_keys_of_a_release_with_the_signing_keys(production_build, keys_directory):
    keys = production_build.production_keys(keys_directory, 0, 0)
    assert keys.b0_signing.name == "b0_signing_private.pem"
    assert [path.name for path in keys.b0_public] == [
        "b0_reserve_1_public.pem",
        "b0_reserve_2_public.pem",
    ]
    assert keys.mcuboot_signing.name == "mcuboot_signing_private.pem"
    assert [path.name for path in keys.mcuboot_verification] == [
        "mcuboot_signing_public.pem",
        "mcuboot_reserve_1_public.pem",
        "mcuboot_reserve_2_public.pem",
    ]
    assert keys.mcuboot_signing_public.name == "mcuboot_signing_public.pem"


@pytest.mark.verifies("FW-24")
def test_keys_of_a_release_signed_with_reserve_keys(production_build, keys_directory):
    # b0 provisions the key that signs and the keys after it; MCUboot keeps its three keys in order
    keys = production_build.production_keys(keys_directory, 1, 1)
    assert keys.b0_signing.name == "b0_reserve_1_private.pem"
    assert [path.name for path in keys.b0_public] == ["b0_reserve_2_public.pem"]
    assert keys.mcuboot_signing.name == "mcuboot_reserve_1_private.pem"
    assert keys.mcuboot_verification[0].name == "mcuboot_signing_public.pem"
    assert keys.mcuboot_signing_public.name == "mcuboot_reserve_1_public.pem"


def test_reserve_private_keys_stay_out_of_a_normal_release(production_build, keys_directory):
    for index in (1, 2):
        for bootloader in ("b0", "mcuboot"):
            (keys_directory / f"{bootloader}_reserve_{index}_private.pem").unlink()
    keys = production_build.production_keys(keys_directory, 0, 0)
    assert keys.b0_signing.is_file()


def test_missing_key_file_is_reported(production_build, keys_directory):
    (keys_directory / "mcuboot_reserve_2_public.pem").unlink()
    with pytest.raises(production_build.ProductionBuildError, match="mcuboot_reserve_2_public"):
        production_build.production_keys(keys_directory, 0, 0)


def test_configuration_gives_every_key_to_sysbuild(production_build, keys_directory):
    keys = production_build.production_keys(keys_directory, 0, 0)
    text = production_build.configuration(keys)
    assert f'SB_CONFIG_SECURE_BOOT_SIGNING_KEY_FILE="{keys.b0_signing}"' in text
    assert f'SB_CONFIG_BOOT_SIGNATURE_KEY_FILE="{keys.mcuboot_signing}"' in text
    verification = ",".join(str(path) for path in keys.mcuboot_verification)
    assert f'SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES="{verification}"' in text
    assert "SB_CONFIG_SECURE_BOOT_PUBLIC_KEY_FILES=" in text


@pytest.mark.verifies("FW-19")
def test_production_keys_pass_the_key_check(production_build, keys_directory):
    production_build.check_keys_for_production(
        production_build.production_keys(keys_directory, 0, 0)
    )


@pytest.mark.verifies("FW-19")
def test_development_keys_are_refused_for_production(production_build):
    development = production_build.REPOSITORY_ROOT / "keys" / "dev"
    keys = production_build.production_keys(development, 0, 0)
    with pytest.raises(production_build.ProductionBuildError, match="refused for production"):
        production_build.check_keys_for_production(keys)


@pytest.mark.verifies("FW-19")
def test_keys_directory_inside_the_repository_is_refused(production_build, checkout):
    inside = checkout / "keys"
    inside.mkdir()
    with pytest.raises(production_build.ProductionBuildError, match="inside the repository"):
        production_build.check_keys_directory(inside, checkout)


def test_missing_keys_directory_is_refused(production_build, tmp_path, checkout):
    with pytest.raises(production_build.ProductionBuildError, match="not a directory"):
        production_build.check_keys_directory(tmp_path / "missing", checkout)


def test_tagged_clean_checkout_gives_its_commit_and_tag(production_build, checkout):
    git(checkout, "tag", "v1.2.3")
    commit, tag = production_build.check_checkout(checkout, rehearsal=False)
    assert len(commit) == 40
    assert tag == "v1.2.3"


def test_checkout_with_changes_is_refused(production_build, checkout):
    git(checkout, "tag", "v1.2.3")
    (checkout / "README.md").write_text("changed\n", encoding="utf-8")
    with pytest.raises(production_build.ProductionBuildError, match="has changes"):
        production_build.check_checkout(checkout, rehearsal=True)


def test_untagged_commit_is_refused_outside_a_rehearsal(production_build, checkout):
    with pytest.raises(production_build.ProductionBuildError, match="has no tag"):
        production_build.check_checkout(checkout, rehearsal=False)
    _, tag = production_build.check_checkout(checkout, rehearsal=True)
    assert tag is None


def test_provision_with_the_b0_keys_in_order_passes(production_build, keys_directory, tmp_path):
    keys = production_build.production_keys(keys_directory, 0, 0)
    write_provision(
        production_build, tmp_path / "app_provision.hex", [keys.b0_signing, *keys.b0_public]
    )
    production_build.check_provision(tmp_path, keys)


def test_provision_with_other_keys_is_refused(production_build, keys_directory, tmp_path):
    keys = production_build.production_keys(keys_directory, 0, 0)
    write_provision(
        production_build, tmp_path / "app_provision.hex", [*keys.b0_public, keys.b0_signing]
    )
    with pytest.raises(production_build.ProductionBuildError, match="provision data"):
        production_build.check_provision(tmp_path, keys)


def test_record_of_a_development_build_is_refused(production_build, tmp_path):
    (tmp_path / "signing_keys.json").write_text(
        json.dumps({"build_type": "release", "verdict": "development", "keys": []}),
        encoding="utf-8",
    )
    with pytest.raises(production_build.ProductionBuildError, match="production release"):
        production_build.check_record(tmp_path)


def test_release_record_lists_every_file_with_its_hash(production_build, tmp_path):
    for name in production_build.RELEASE_FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
    keys_record = {"keys": [{"role": "b0 signing key", "public_key_sha256": "00"}]}
    production_build.write_release_record(tmp_path, "a" * 40, "v1.2.3", keys_record)

    record = json.loads((tmp_path / "release_record.json").read_text(encoding="utf-8"))
    assert record["tag"] == "v1.2.3"
    assert not record["rehearsal"]
    assert record["keys"] == keys_record["keys"]
    assert (
        record["files"]["merged_tessera_nrf52840.hex"]
        == hashlib.sha256(b"merged_tessera_nrf52840.hex").hexdigest()
    )
    sums = (tmp_path / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums) == len(production_build.RELEASE_FILES)


def test_release_with_a_missing_file_is_refused(production_build, tmp_path):
    with pytest.raises(production_build.ProductionBuildError, match="missing from the build"):
        production_build.write_release_record(tmp_path, "a" * 40, None, {"keys": []})
