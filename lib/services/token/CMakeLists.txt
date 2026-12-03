# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_token)
zephyr_library_sources(
  token_apdu.c
  token_area.c
  token_channels.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_TOKEN_MODULE
  token_data.c
  token_key.c
  token_lifecycle.c
  token_module.c
  token_openpgp.c
  token_openpgp_data.c
  token_openpgp_key.c
  token_pin.c
  token_store.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_TOKEN_TEST_SHELL
  token_test_shell.c
)
