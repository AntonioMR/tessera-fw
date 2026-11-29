#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Adds a reader to the Info.plist of libccid, which binds only the readers that it lists.

pcscd loads libccid for a USB device whose vendor and product ID are in the ifdVendorID and
ifdProductID arrays of the Info.plist of the driver bundle, at the same position, with the name of
the reader in ifdFriendlyName. A reader already listed is left as it is.

Usage:
  add_libccid_reader.py INFO_PLIST VENDOR_ID PRODUCT_ID NAME
  add_libccid_reader.py /usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist \
      0x1209 0x0001 "Tessera Badge"
"""

import argparse
import plistlib
import sys
from pathlib import Path


def add_reader(info_plist: Path, vendor_id: str, product_id: str, name: str) -> bool:
    """Add the reader to the Info.plist; return False if it was already listed."""
    with info_plist.open("rb") as stream:
        info = plistlib.load(stream)

    if (vendor_id, product_id) in zip(info["ifdVendorID"], info["ifdProductID"], strict=True):
        return False

    info["ifdVendorID"].append(vendor_id)
    info["ifdProductID"].append(product_id)
    info["ifdFriendlyName"].append(name)

    with info_plist.open("wb") as stream:
        plistlib.dump(info, stream)

    return True


def main(arguments: list[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("info_plist", type=Path, help="Info.plist of the libccid bundle")
    parser.add_argument("vendor_id", help="USB vendor ID, for example 0x1209")
    parser.add_argument("product_id", help="USB product ID, for example 0x0001")
    parser.add_argument("name", help="name of the reader")
    options = parser.parse_args(arguments)

    added = add_reader(
        options.info_plist, options.vendor_id.lower(), options.product_id.lower(), options.name
    )
    print(f"{options.vendor_id}:{options.product_id} {'added' if added else 'already listed'}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
