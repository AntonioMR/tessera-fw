# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_token)
zephyr_library_sources(
  token_apdu.c
  token_channels.c
  token_openpgp.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_TOKEN_MODULE
  token_module.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_TOKEN_TEST_SHELL
  token_test_shell.c
)
