# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_token_unit)

set(TOKEN_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/token)

# Module-internal headers of the token service, and its sources that the image builds with the
# module only: the OpenPGP application, the PINs, the keys and the OpenPGP area, on a fake of the
# cryptographic interface.
target_include_directories(app PRIVATE ${TOKEN_SOURCE_DIRECTORY})
target_sources(app PRIVATE
  src/fake_crypto.c
  src/test_apdu.c
  src/test_area.c
  src/test_data.c
  src/test_key.c
  src/test_lifecycle.c
  src/test_openpgp.c
  src/test_openpgp_data.c
  src/test_openpgp_key_use.c
  src/test_openpgp_keys.c
  src/test_openpgp_lifecycle.c
  src/test_openpgp_pins.c
  src/test_pin.c
  ${TOKEN_SOURCE_DIRECTORY}/token_data.c
  ${TOKEN_SOURCE_DIRECTORY}/token_key.c
  ${TOKEN_SOURCE_DIRECTORY}/token_lifecycle.c
  ${TOKEN_SOURCE_DIRECTORY}/token_openpgp.c
  ${TOKEN_SOURCE_DIRECTORY}/token_openpgp_data.c
  ${TOKEN_SOURCE_DIRECTORY}/token_openpgp_key.c
  ${TOKEN_SOURCE_DIRECTORY}/token_pin.c
  ${TOKEN_SOURCE_DIRECTORY}/token_store.c
)
