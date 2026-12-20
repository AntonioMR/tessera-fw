/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Version information of the image at VERSION_INFO_OFFSET (0x100, <tessera/version.h>) from the
 * start of its code, after the vector table: in the rom_start section, whose start is the start of
 * the slot, so the code starts at CONFIG_ROM_START_OFFSET. The build check of the version
 * information checks the address (tests/build/test_release_version.py).
 */

. = 0x100 + CONFIG_ROM_START_OFFSET;
KEEP(*(.tessera_version_info))
