# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_security_key_integration)

# The channels of the application, which the service reads and observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal headers of the security key service, and driver-internal header of the
# STSAFE-A120, for its test hook that forgets the device.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/security_key
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120
)
target_sources(app PRIVATE
  src/fake_security_key_hid.c
  src/security_key_test.c
  src/test_client_pin.c
  src/test_credentials.c
  src/test_module.c
  src/test_pin.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
# On the badge target (Renode), the tests end with the stack use of the Security key queue.
target_sources_ifdef(CONFIG_BOARD_TESSERA app PRIVATE src/security_key_stack_report.c)
