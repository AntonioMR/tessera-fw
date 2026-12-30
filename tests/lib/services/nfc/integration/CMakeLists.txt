# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_nfc_integration)

# The application state channel, which the service observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal headers of the NFC content service, to check the tag content.
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/nfc)
target_sources(app PRIVATE
  src/nfc_test.c
  src/test_configuration.c
  src/test_erase.c
  src/test_events.c
  src/test_rf_busy.c
  src/test_state.c
  src/test_vcard.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
