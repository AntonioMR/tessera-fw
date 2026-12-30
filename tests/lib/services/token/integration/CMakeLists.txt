# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_token_integration)

# The channels of the application, which the service reads and observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal headers of the token service, and driver-internal header of the STSAFE-A120,
# for its test hook that forgets the device.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/token
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120
)
target_sources(app PRIVATE
  src/test_data_objects.c
  src/test_erase.c
  src/test_key_use.c
  src/test_keys.c
  src/test_lifecycle.c
  src/test_module.c
  src/test_pins.c
  src/test_setup.c
  src/token_integration.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
# On the badge target (Renode), the tests end with the stack use of the Token queue.
target_sources_ifdef(CONFIG_BOARD_TESSERA app PRIVATE src/token_stack_report.c)
