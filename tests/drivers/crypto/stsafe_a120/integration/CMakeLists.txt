# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_stsafe_a120_integration)

# Driver-internal header of the frame transfers.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120)
target_sources(app PRIVATE
  src/stsafe_a120_test.c
  src/test_driver.c
  src/test_driver_keys.c
  src/test_driver_session.c
  src/test_driver_symmetric.c
  src/test_emulator.c
  src/test_emulator_commands.c
  src/test_emulator_content.c
  src/test_emulator_keys.c
  src/test_emulator_session.c
  src/test_emulator_symmetric.c
  src/test_power_sequence.c
)
