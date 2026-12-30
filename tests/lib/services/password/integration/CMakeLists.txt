# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_password_integration)

# The application state channel, which the crypto service observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal header of the password keyboard service, for the layout of its records, and
# driver-internal header of the STSAFE-A120, for its test hook that forgets the device.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/password
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../drivers/crypto/stsafe_a120
)
target_sources(app PRIVATE
  src/fake_password_keyboard.c
  src/password_test.c
  src/test_erase.c
  src/test_service.c
  src/test_typing.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
