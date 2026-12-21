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


# Firmware version of the MCUboot of the release build of the tests
RELEASE_MCUBOOT_VERSION = 3
# Start of the code of MCUboot in its binary (CONFIG_ROM_START_OFFSET), and the place of its version
# information (VERSION_INFO_OFFSET of include/tessera/version.h)
ROM_START_OFFSET = 0x200
VERSION_INFO_OFFSET = 0x100
# Committer date of the release commit: 2026-12-25 10:00:00 UTC
RELEASE_COMMIT_DATE = 1798192800


def write_mcuboot_image(directory, code: bytes, information: bytes = bytes(60)):
    """An MCUboot image directory: its configuration and an unsigned binary with the code after its
    version information."""
    (directory / "zephyr").mkdir(parents=True)
    (directory / "zephyr" / ".config").write_text(
        f"CONFIG_ROM_START_OFFSET=0x{ROM_START_OFFSET:x}\n", encoding="utf-8"
    )
    binary = bytes(ROM_START_OFFSET + VERSION_INFO_OFFSET) + information + code
    (directory / "zephyr" / "zephyr.bin").write_bytes(binary)
    return directory


def write_release_build(directory) -> None:
    """A release build directory: the release files, the records of the version information of the
    application and of MCUboot, and both MCUboot images."""
    for name in RELEASE_FILES_OF_THE_BUILD:
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(name.encode())
    record = {
        "image": "application",
        "version": 1,
        "subversion": 2,
        "revision": 3,
        "tweak": 0,
        "counter": 0x01020003,
        "release": True,
        "hardware_revision": 0,
        "signing_keys": "production",
        "commit": "abcdef12" + "0" * 32,
        "commit_date": RELEASE_COMMIT_DATE,
        "branch": "",
        "dirty": False,
    }
    (directory / "app" / "zephyr" / "tessera_version.json").write_text(json.dumps(record))
    for image in ("mcuboot", "mcuboot_s1_variant"):
        write_mcuboot_image(directory / image, image.encode())
    mcuboot_record = dict(record, image="mcuboot_s0", counter=RELEASE_MCUBOOT_VERSION)
    (directory / "mcuboot" / "zephyr" / "tessera_version.json").write_text(
        json.dumps(mcuboot_record)
    )


# Files of the build that a release takes
RELEASE_FILES_OF_THE_BUILD = (
    "merged_tessera_nrf52840.hex",
    "app_provision.hex",
    "dfu_application.zip",
    "dfu_mcuboot.zip",
    "app/zephyr/zephyr.signed.bin",
    "signed_by_mcuboot_and_b0_mcuboot.bin",
    "signed_by_mcuboot_and_b0_mcuboot_s1_variant.bin",
)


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


@pytest.mark.verifies("SW-13")
def test_tagged_clean_checkout_gives_its_commit_and_tag(production_build, checkout):
    git(checkout, "tag", "v1.2.3")
    commit, tag = production_build.check_checkout(checkout, rehearsal=False, tag="v1.2.3")
    assert len(commit) == 40
    assert tag == "v1.2.3"


def test_tag_of_the_version_is_found_among_other_tags(production_build, checkout):
    git(checkout, "tag", "documentation-review")
    git(checkout, "tag", "v1.2.3")

    _, tag = production_build.check_checkout(checkout, rehearsal=False, tag="v1.2.3")

    assert tag == "v1.2.3"


def test_checkout_with_changes_is_refused(production_build, checkout):
    git(checkout, "tag", "v1.2.3")
    (checkout / "README.md").write_text("changed\n", encoding="utf-8")
    with pytest.raises(production_build.ProductionBuildError, match="has changes"):
        production_build.check_checkout(checkout, rehearsal=True, tag="v1.2.3")


def test_untagged_commit_is_refused_outside_a_rehearsal(production_build, checkout):
    with pytest.raises(production_build.ProductionBuildError, match="has no tag"):
        production_build.check_checkout(checkout, rehearsal=False, tag="v1.2.3")
    _, tag = production_build.check_checkout(checkout, rehearsal=True, tag="v1.2.3")
    assert tag is None


@pytest.mark.verifies("SW-13")
def test_tag_of_another_version_is_refused(production_build, checkout):
    git(checkout, "tag", "v1.2.2")

    with pytest.raises(production_build.ProductionBuildError, match="has no tag v1.2.3"):
        production_build.check_checkout(checkout, rehearsal=False, tag="v1.2.3")


def test_release_tag_is_the_version_of_the_version_file(production_build, tmp_path):
    (tmp_path / "VERSION").write_text(
        "VERSION_MAJOR = 0\nVERSION_MINOR = 1\nPATCHLEVEL = 4\nVERSION_TWEAK = 0\n",
        encoding="utf-8",
    )

    assert production_build.release_tag(tmp_path / "VERSION") == "v0.1.4"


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


@pytest.mark.verifies("SW-13")
def test_release_holds_the_files_under_their_official_names(production_build, tmp_path):
    write_release_build(tmp_path)
    keys_record = {"keys": [{"role": "b0 signing key", "public_key_sha256": "00"}]}

    release = production_build.write_release_record(tmp_path, "a" * 40, "v1.2.3", keys_record)

    record = json.loads((release / "release_record.json").read_text(encoding="utf-8"))
    assert release == tmp_path / "release"
    assert record["tag"] == "v1.2.3"
    assert not record["rehearsal"]
    assert record["version"] == "1.2.3"
    assert record["keys"] == keys_record["keys"]
    assert record["mcuboot"]["version"] == RELEASE_MCUBOOT_VERSION
    assert set(record["mcuboot"]["digests"]) == {"s0", "s1"}
    assert record["mcuboot"]["changed"] is None
    assert record["files"]["tessera_v1.2.3_261225_abcdef12_merged.hex"] == (
        hashlib.sha256(b"merged_tessera_nrf52840.hex").hexdigest()
    )
    assert set(record["files"]) == {
        "tessera_v1.2.3_261225_abcdef12.bin",
        "tessera_v1.2.3_261225_abcdef12.zip",
        "tessera_v1.2.3_261225_abcdef12_merged.hex",
        "tessera_v1.2.3_261225_abcdef12_provision.hex",
        "tessera_mcuboot_v1.2.3_b3_261225_abcdef12_s0.bin",
        "tessera_mcuboot_v1.2.3_b3_261225_abcdef12_s1.bin",
        "tessera_mcuboot_v1.2.3_b3_261225_abcdef12.zip",
    }
    sums = (release / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert len(sums) == len(record["files"])


def test_digest_of_mcuboot_leaves_out_its_version_information(production_build, tmp_path):
    first = write_mcuboot_image(tmp_path / "first", b"code", information=b"\x01" * 60)
    second = write_mcuboot_image(tmp_path / "second", b"code", information=b"\x02" * 60)
    other = write_mcuboot_image(tmp_path / "other", b"edoc", information=b"\x01" * 60)

    assert production_build.mcuboot_digest(first) == production_build.mcuboot_digest(second)
    assert production_build.mcuboot_digest(first) != production_build.mcuboot_digest(other)


@pytest.mark.parametrize(
    "version, digests, changed",
    [(3, {"s0": "a", "s1": "b"}, False), (4, {"s0": "c", "s1": "d"}, True)],
)
def test_mcuboot_compared_with_the_previous_release(production_build, version, digests, changed):
    previous = {"mcuboot": {"version": 3, "digests": {"s0": "a", "s1": "b"}}}
    mcuboot = {"version": version, "digests": digests}

    assert production_build.check_mcuboot_version(mcuboot, previous) is changed


def test_first_release_has_no_previous_mcuboot(production_build):
    assert production_build.check_mcuboot_version({"version": 1, "digests": {}}, None) is None


@pytest.mark.verifies("SW-04")
def test_changed_mcuboot_with_the_same_version_is_refused(production_build):
    previous = {"mcuboot": {"version": 3, "digests": {"s0": "a", "s1": "b"}}}
    mcuboot = {"version": 3, "digests": {"s0": "c", "s1": "b"}}

    with pytest.raises(production_build.ProductionBuildError, match="raise SB_CONFIG"):
        production_build.check_mcuboot_version(mcuboot, previous)


def test_lower_mcuboot_version_is_refused(production_build):
    previous = {"mcuboot": {"version": 3, "digests": {"s0": "a", "s1": "b"}}}

    with pytest.raises(production_build.ProductionBuildError, match="lower"):
        production_build.check_mcuboot_version({"version": 2, "digests": {}}, previous)


def test_raised_version_of_an_unchanged_mcuboot_warns(production_build, capsys):
    previous = {"mcuboot": {"version": 3, "digests": {"s0": "a", "s1": "b"}}}
    mcuboot = {"version": 4, "digests": {"s0": "a", "s1": "b"}}

    assert production_build.check_mcuboot_version(mcuboot, previous) is False
    assert "spends a slot" in capsys.readouterr().err


def test_previous_record_without_mcuboot_is_refused(production_build):
    with pytest.raises(production_build.ProductionBuildError, match="no MCUboot"):
        production_build.check_mcuboot_version({"version": 1, "digests": {}}, {"tag": "v0.1.0"})


def test_release_with_a_missing_file_is_refused(production_build, tmp_path):
    with pytest.raises(production_build.ProductionBuildError, match="missing from the build"):
        production_build.write_release_record(tmp_path, "a" * 40, None, {"keys": []})
