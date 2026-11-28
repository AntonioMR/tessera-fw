# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_security_key_unit)

# Module-internal headers of the security key service.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/security_key
)
target_sources(app PRIVATE
  src/fake_client_pin.c
  src/fake_credential.c
  src/fake_hmac_secret.c
  src/fake_store.c
  src/test_cbor.c
  src/test_credential_management.c
  src/test_ctap.c
  src/test_ctap_client_pin.c
  src/test_ctap_commands.c
  src/test_ctap_request.c
  src/test_ctap_response.c
  src/test_ctaphid.c
  src/test_extensions.c
  src/test_resident.c
)
