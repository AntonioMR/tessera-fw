# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_stsafe_a120_unit)

# Driver-internal header of the frame transfers, and the STSELib headers of the platform layer.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120
  $<TARGET_PROPERTY:stselib,INTERFACE_INCLUDE_DIRECTORIES>
)
target_sources(app PRIVATE
  src/stsafe_a120_test.c
  src/test_api.c
  src/test_platform.c
  src/test_platform_crypto.c
  src/test_power.c
  src/test_transfer.c
)
