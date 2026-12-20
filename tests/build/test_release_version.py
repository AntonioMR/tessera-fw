# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the versions of the release build (docs/versioning.md).

The application is signed with the version of app/VERSION, and MCUboot, in S0 and S1, carries the
firmware version of SB_CONFIG_TESSERA_MCUBOOT_VERSION in its fw_info structure, which b0 compares
with its monotonic counter.
"""

import importlib.util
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


@pytest.fixture(scope="session")
def version_file_version():
    """The version of app/VERSION, read by scripts/firmware_version.py."""
    specification = importlib.util.spec_from_file_location("firmware_version", SCRIPT_PATH)
    module = importlib.util.module_from_spec(specification)
    sys.modules[specification.name] = module
    specification.loader.exec_module(module)
    return module.read_version()


@pytest.mark.verifies("SW-13")
def test_application_is_signed_with_the_version_of_the_version_file(
    release_build, application_configuration, version_file_version
):
    image = (release_build / "app" / "zephyr" / "zephyr.signed.bin").read_bytes()
    magic, *_, major, minor, revision, build_number = struct.unpack_from(IMAGE_HEADER_FORMAT, image)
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
    configuration, _ = mcuboot_image

    assert "SB_CONFIG_TESSERA_MCUBOOT_VERSION" in sysbuild_configuration
    assert (
        configuration["CONFIG_FW_INFO_FIRMWARE_VERSION"]
        == sysbuild_configuration["SB_CONFIG_TESSERA_MCUBOOT_VERSION"]
    )


@pytest.mark.verifies("SW-04", "SW-13")
def test_fw_info_of_mcuboot_carries_its_firmware_version(sysbuild_configuration, mcuboot_image):
    configuration, binary = mcuboot_image
    offset = int(configuration["CONFIG_ROM_START_OFFSET"], 0) + int(
        configuration["CONFIG_FW_INFO_OFFSET"], 0
    )

    (magic,) = struct.unpack_from(FW_INFO_MAGIC_FORMAT, binary, offset)
    (version,) = struct.unpack_from(FW_INFO_VERSION_FORMAT, binary, offset + FW_INFO_VERSION_OFFSET)

    assert magic == FW_INFO_MAGIC_COMMON, "no fw_info structure at its offset"
    assert version == int(sysbuild_configuration["SB_CONFIG_TESSERA_MCUBOOT_VERSION"])
