# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_led)
zephyr_library_sources(
  led_channels.c
  led_indication.c
  led_pattern.c
)
