# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_password)
zephyr_library_sources(
  password_channels.c
  password_layout.c
  password_slot.c
  password_typing.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_PASSWORD_MODULE
  password_module.c
  password_module_typing.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_PASSWORD_KEYBOARD
  password_keyboard.c
)
