# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_crypto_unit)

# Module-internal sources of the crypto service, built without the module, whose operations of
# the secure element are fakes (src/test_interface_secure_element.c).
set(CRYPTO_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/crypto)
target_include_directories(app PRIVATE ${CRYPTO_SOURCE_DIRECTORY})

# The calls that reach the PSA engine are counted, so that the tests see the keys that the
# interface refuses by itself: without a persistent storage, the engine refuses them as well.
zephyr_ld_options(-Wl,--wrap=psa_generate_key -Wl,--wrap=psa_import_key)

target_sources(app PRIVATE
  src/test_interface.c
  src/test_interface_derivation.c
  src/test_interface_multipart.c
  src/test_interface_secure_element.c
  src/test_interface_symmetric.c
  src/test_interface_trusted.c
  src/test_key_record.c
  src/test_status.c
  ${CRYPTO_SOURCE_DIRECTORY}/crypto_interface.c
  ${CRYPTO_SOURCE_DIRECTORY}/crypto_interface_derivation.c
  ${CRYPTO_SOURCE_DIRECTORY}/crypto_interface_multipart.c
  ${CRYPTO_SOURCE_DIRECTORY}/crypto_key_record.c
  ${CRYPTO_SOURCE_DIRECTORY}/crypto_status.c
)
