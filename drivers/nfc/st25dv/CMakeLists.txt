# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_st25dv)
zephyr_library_sources(st25dv.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_ST25DV_EMULATOR emulator/st25dv_emulator.c)
