# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_security_key)
zephyr_library_sources(
  security_key_channels.c
  security_key_ctaphid.c
)
