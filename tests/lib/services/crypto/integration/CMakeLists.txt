# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_crypto_integration)

# The application state channel, which the service observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Driver-internal header of the STSAFE-A120, for its test hook that forgets the device.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120
)
target_sources(app PRIVATE
  src/crypto_test.c
  src/test_derivation.c
  src/test_erase.c
  src/test_keys.c
  src/test_pairing.c
  src/test_power.c
  src/test_self_test.c
  src/test_storage.c
  src/test_symmetric.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
# On the badge target (Renode), the tests end with the stack use of the Crypto queue.
target_sources_ifdef(CONFIG_BOARD_TESSERA app PRIVATE src/crypto_stack_report.c)
