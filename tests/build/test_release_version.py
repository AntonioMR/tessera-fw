# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the versions of the release build (docs/versioning.md).

The application is signed with the version of app/VERSION, and MCUboot, in S0 and S1, carries the
firmware version of SB_CONFIG_TESSERA_MCUBOOT_VERSION in its fw_info structure, which b0 compares
with its monotonic counter. Every image carries its version information (struct version_info of
<tessera/version.h>) at VERSION_INFO_OFFSET from the start of its code.
"""

import importlib.util
import json
import struct
import sys
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[2] / "scripts" / "firmware_version.py"
# MCUboot image header: magic, load address, header size, protected TLV area size, image size,
# flags, version (major, minor, revision, build number)
IMAGE_HEADER_FORMAT = "<IIHHIIBBHI"
IMAGE_MAGIC = 0x96F3B83D
# fw_info structure of the nRF Connect SDK: three magic words, the first one common to every
# structure of the SDK, then the total size, the size and the firmware version
FW_INFO_MAGIC_COMMON = 0x281EE6DE
FW_INFO_MAGIC_FORMAT = "<I"
FW_INFO_VERSION_OFFSET = 20
FW_INFO_VERSION_FORMAT = "<I"
# struct version_info of <tessera/version.h>: magic, layout, image, version, subversion, revision,
# flags, counter, commit date, commit, signing keys, hardware revision, reserved, branch
VERSION_INFO_FORMAT = "<IBBBBHHIIIBB2s32s"
VERSION_INFO_MAGIC = 0x56534554
VERSION_INFO_LAYOUT = 1
VERSION_INFO_OFFSET = 0x100
VERSION_INFO_FLAG_DIRTY = 0x0001
VERSION_INFO_FLAG_RELEASE = 0x0002
VERSION_INFO_FLAG_NO_COMMIT = 0x0004
# enum version_image and enum version_signing_keys of <tessera/version.h>
IMAGES = {"application": 0, "mcuboot": 1, "mcuboot_s1_variant": 2}
SIGNING_KEYS = {"none": 0, "development": 1, "production": 2}
# Hexadecimal digits of the commit kept in the version information: its first 32 bits
COMMIT_PREFIX_LENGTH = 8
COMMIT_PREFIX_BASE = 16


def read_version_info(binary: bytes, offset: int) -> dict:
    """The version information of an image binary at the offset, as named fields."""
    fields = struct.unpack_from(VERSION_INFO_FORMAT, binary, offset)
    names = (
        "magic",
        "layout",
        "image",
        "version",
        "subversion",
        "revision",
        "flags",
        "counter",
        "commit_date",
        "commit",
        "signing_keys",
        "hardware_revision",
        "reserved",
        "branch",
    )
    info = dict(zip(names, fields, strict=True))
    info["branch"] = info["branch"].split(b"\0", 1)[0].decode("ascii")
    return info


@pytest.fixture(scope="session")
def version_file_version():
    """The version of app/VERSION, read by scripts/firmware_version.py."""
    specification = importlib.util.spec_from_file_location("firmware_version", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module.read_version()


@pytest.fixture(scope="session")
def signed_application_image(release_build) -> bytes:
    """The application image of the release build, as signed for MCUboot."""
    return (release_build / "app" / "zephyr" / "zephyr.signed.bin").read_bytes()


@pytest.fixture(scope="session")
def application_version_info(signed_application_image) -> dict:
    """The version information of the signed application: after its header."""
    header_size = struct.unpack_from(IMAGE_HEADER_FORMAT, signed_application_image)[2]
    return read_version_info(signed_application_image, header_size + VERSION_INFO_OFFSET)


@pytest.fixture(scope="session")
def application_record(release_build) -> dict:
    """The record of the version information of the application, written by the build."""
    path = release_build / "app" / "zephyr" / "tessera_version.json"
    if not path.is_file():
        pytest.fail(f"{path} not found: no version information generated")
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def signing_keys_verdict(release_build) -> str:
    """The verdict of the key check of the release build: development or production."""
    record = json.loads((release_build / "signing_keys.json").read_text(encoding="utf-8"))
    return record["verdict"]


def mcuboot_version_info(image) -> dict:
    """The version information of an MCUboot image: after the vector table, at the start of its
    code."""
    offset = int(image.configuration["CONFIG_ROM_START_OFFSET"], 0) + VERSION_INFO_OFFSET
    return read_version_info(image.binary, offset)


@pytest.mark.verifies("SW-13")
def test_application_is_signed_with_the_version_of_the_version_file(
    signed_application_image, application_configuration, version_file_version
):
    magic, *_, major, minor, revision, build_number = struct.unpack_from(
        IMAGE_HEADER_FORMAT, signed_application_image
    )
    version = version_file_version

    assert magic == IMAGE_MAGIC, "no MCUboot header at the start of the signed application"
    assert (major, minor, revision, build_number) == (
        version.version,
        version.subversion,
        version.revision,
        version.tweak,
    )
    assert application_configuration["CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION"] == (
        f'"{version.text()}+{version.tweak}"'
    )


@pytest.mark.verifies("SW-04", "SW-13")
def test_mcuboot_firmware_version_is_the_sysbuild_setting(sysbuild_configuration, mcuboot_image):
    assert "SB_CONFIG_TESSERA_MCUBOOT_VERSION" in sysbuild_configuration
    assert (
        mcuboot_image.configuration["CONFIG_FW_INFO_FIRMWARE_VERSION"]
        == sysbuild_configuration["SB_CONFIG_TESSERA_MCUBOOT_VERSION"]
    )


@pytest.mark.verifies("SW-04", "SW-13")
def test_fw_info_of_mcuboot_carries_its_firmware_version(sysbuild_configuration, mcuboot_image):
    configuration = mcuboot_image.configuration
    offset = int(configuration["CONFIG_ROM_START_OFFSET"], 0) + int(
        configuration["CONFIG_FW_INFO_OFFSET"], 0
    )

    (magic,) = struct.unpack_from(FW_INFO_MAGIC_FORMAT, mcuboot_image.binary, offset)
    (version,) = struct.unpack_from(
        FW_INFO_VERSION_FORMAT, mcuboot_image.binary, offset + FW_INFO_VERSION_OFFSET
    )

    assert magic == FW_INFO_MAGIC_COMMON, "no fw_info structure at its offset"
    assert version == int(sysbuild_configuration["SB_CONFIG_TESSERA_MCUBOOT_VERSION"])


@pytest.mark.verifies("MU-04", "SW-13")
def test_application_carries_its_version_information(
    application_version_info,
    application_configuration,
    version_file_version,
    signing_keys_verdict,
):
    info = application_version_info
    version = version_file_version

    assert (info["magic"], info["layout"]) == (VERSION_INFO_MAGIC, VERSION_INFO_LAYOUT)
    assert info["image"] == IMAGES["application"]
    assert (info["version"], info["subversion"], info["revision"]) == (
        version.version,
        version.subversion,
        version.revision,
    )
    assert info["counter"] == version.security_counter()
    assert info["flags"] & VERSION_INFO_FLAG_RELEASE, "a release build without the release flag"
    assert info["signing_keys"] == SIGNING_KEYS[signing_keys_verdict]
    assert info["hardware_revision"] == int(
        application_configuration["CONFIG_TESSERA_HARDWARE_REVISION"]
    )
    assert info["reserved"] == bytes(2)


@pytest.mark.verifies("MU-04")
def test_version_information_of_the_application_is_the_record_of_the_build(
    application_version_info, application_record
):
    info = application_version_info
    record = application_record

    assert info["commit_date"] == record["commit_date"]
    assert info["branch"] == record["branch"]
    assert bool(info["flags"] & VERSION_INFO_FLAG_DIRTY) == record["dirty"]
    if record["commit"] is None:
        assert info["flags"] & VERSION_INFO_FLAG_NO_COMMIT
        assert info["commit"] == 0
    else:
        assert info["commit"] == int(record["commit"][:COMMIT_PREFIX_LENGTH], COMMIT_PREFIX_BASE)


@pytest.mark.verifies("MU-04", "SW-13")
def test_mcuboot_carries_its_version_information(
    mcuboot_image, sysbuild_configuration, version_file_version, signing_keys_verdict
):
    info = mcuboot_version_info(mcuboot_image)
    version = version_file_version

    assert (info["magic"], info["layout"]) == (VERSION_INFO_MAGIC, VERSION_INFO_LAYOUT)
    assert info["image"] == IMAGES[mcuboot_image.name]
    assert (info["version"], info["subversion"], info["revision"]) == (
        version.version,
        version.subversion,
        version.revision,
    )
    assert info["counter"] == int(sysbuild_configuration["SB_CONFIG_TESSERA_MCUBOOT_VERSION"])
    assert info["flags"] & VERSION_INFO_FLAG_RELEASE, "a release build without the release flag"
    assert info["signing_keys"] == SIGNING_KEYS[signing_keys_verdict]


@pytest.mark.verifies("MU-04")
def test_every_image_carries_the_identity_of_the_same_build(
    mcuboot_image, application_version_info
):
    info = mcuboot_version_info(mcuboot_image)

    for field in ("commit", "commit_date", "branch", "flags"):
        assert info[field] == application_version_info[field], field
