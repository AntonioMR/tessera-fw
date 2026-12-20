# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Out-of-tree drivers. Add one add_subdirectory() per driver class. Each class adds its drivers
# with add_subdirectory_ifdef().

add_subdirectory(bootloader_slots)
add_subdirectory(charger)
add_subdirectory(crypto)
add_subdirectory(flash_write_protect)
add_subdirectory(nfc)
add_subdirectory(power)
add_subdirectory(provisioning_data)
add_subdirectory(vbus_detect)
