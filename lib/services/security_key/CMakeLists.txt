# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_security_key)
zephyr_library_sources(
  security_key_cbor.c
  security_key_channels.c
  security_key_credential_management.c
  security_key_ctap.c
  security_key_ctap_request.c
  security_key_ctap_response.c
  security_key_ctaphid.c
  security_key_resident.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_SECURITY_KEY_MODULE
  security_key_client_pin.c
  security_key_credential.c
  security_key_hmac_secret.c
  security_key_module.c
  security_key_pin_protocol.c
  security_key_store.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_SECURITY_KEY_HID
  security_key_hid.c
)
