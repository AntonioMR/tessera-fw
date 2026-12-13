# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Build checks of the signed application image of the release build.

MCUboot refuses an application without a security counter, and one whose counter is lower than the
stored counter (app/sysbuild/mcuboot.conf). The build signs the counter, derived from the version of
the image (app/Kconfig), in the protected TLV area: these checks read both from the signed image.
"""

import struct

import pytest

# MCUboot image header: magic, load address, header size, protected TLV area size, image size,
# flags, version (major, minor, revision, build number)
IMAGE_HEADER_FORMAT = "<IIHHIIBBHI"
IMAGE_MAGIC = 0x96F3B83D
# Start of the protected TLV area: magic and total size of the area, header included
TLV_AREA_HEADER_FORMAT = "<HH"
PROTECTED_TLV_AREA_MAGIC = 0x6908
# Header of each TLV: type and length of its value
TLV_HEADER_FORMAT = "<HH"
SECURITY_COUNTER_TLV = 0x50
SECURITY_COUNTER_FORMAT = "<I"
# Security counter derived from the version by imgtool (--security-counter auto)
MAJOR_SHIFT = 24
MINOR_SHIFT = 16


def protected_tlvs(image: bytes, offset: int) -> dict[int, bytes]:
    """The TLVs of the protected area that starts at the offset: value by type."""
    magic, area_size = struct.unpack_from(TLV_AREA_HEADER_FORMAT, image, offset)
    assert magic == PROTECTED_TLV_AREA_MAGIC, "no protected TLV area after the image"
    tlvs = {}
    position = offset + struct.calcsize(TLV_AREA_HEADER_FORMAT)
    while position < offset + area_size:
        tlv_type, length = struct.unpack_from(TLV_HEADER_FORMAT, image, position)
        position += struct.calcsize(TLV_HEADER_FORMAT)
        tlvs[tlv_type] = image[position : position + length]
        position += length
    return tlvs


@pytest.fixture(scope="session")
def signed_application(release_build) -> bytes:
    """The application image of the release build, as signed for MCUboot."""
    path = release_build / "app" / "zephyr" / "zephyr.signed.bin"
    if not path.is_file():
        pytest.fail(f"{path} not found: the release build has no signed application")
    return path.read_bytes()


@pytest.mark.verifies("SW-04")
def test_application_carries_a_security_counter_derived_from_its_version(signed_application):
    fields = struct.unpack_from(IMAGE_HEADER_FORMAT, signed_application)
    magic, _, header_size, protected_size, image_size, _, major, minor, revision, _ = fields
    assert magic == IMAGE_MAGIC, "no MCUboot header at the start of the image"
    assert protected_size > 0, "no protected TLV area: the image has no security counter"

    tlvs = protected_tlvs(signed_application, header_size + image_size)

    assert SECURITY_COUNTER_TLV in tlvs, "no security counter in the protected TLV area"
    (counter,) = struct.unpack(SECURITY_COUNTER_FORMAT, tlvs[SECURITY_COUNTER_TLV])
    assert counter == (major << MAJOR_SHIFT) + (minor << MINOR_SHIFT) + revision
