# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_crypto)
zephyr_library_sources(crypto_channels.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_CRYPTO_MODULE
  crypto_interface.c
  crypto_interface_derivation.c
  crypto_interface_multipart.c
  crypto_key_record.c
  crypto_module.c
  crypto_module_erase.c
  crypto_module_storage.c
  crypto_module_symmetric.c
  crypto_status.c
)
