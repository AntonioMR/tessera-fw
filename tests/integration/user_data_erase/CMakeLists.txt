# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

# The application as it is built for native_sim: its configuration files and its overlay, then
# those of the test.
set(APPLICATION_DIRECTORY ${CMAKE_CURRENT_LIST_DIR}/../../../app)
set(CONF_FILE
  ${APPLICATION_DIRECTORY}/prj.conf
  ${APPLICATION_DIRECTORY}/debug.conf
  ${APPLICATION_DIRECTORY}/boards/native_sim.conf
  ${CMAKE_CURRENT_LIST_DIR}/prj.conf
)
set(DTC_OVERLAY_FILE
  ${APPLICATION_DIRECTORY}/boards/native_sim.overlay
  ${CMAKE_CURRENT_LIST_DIR}/app.overlay
)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_integration_user_data_erase)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../common/emulator_storage/emulator_storage.cmake)

# Module-internal headers: the test writes the data of the security key as its CTAP layer does,
# sends the APDUs of the token, and puts a report in the fault record.
set(LIBRARY_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../lib)
target_include_directories(app PRIVATE
  ${LIBRARY_DIRECTORY}/platform/fault
  ${LIBRARY_DIRECTORY}/services/security_key
  ${LIBRARY_DIRECTORY}/services/token
)

target_sources(app PRIVATE
  src/test_user_data_erase.c
  src/user_data.c
  ${APPLICATION_DIRECTORY}/src/application_channels.c
  ${APPLICATION_DIRECTORY}/src/application_gesture_map.c
  ${APPLICATION_DIRECTORY}/src/application_module.c
  ${APPLICATION_DIRECTORY}/src/application_platform.c
  ${APPLICATION_DIRECTORY}/src/application_state_machine.c
  ${APPLICATION_DIRECTORY}/src/application_update.c
  ${APPLICATION_DIRECTORY}/src/main.c
)
