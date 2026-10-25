# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_nfc)
zephyr_library_sources(
  nfc_channels.c
  nfc_tag_content.c
)
