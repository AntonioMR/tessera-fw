# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_application_unit)

# The application sources, without the platform hooks, which the suite replaces with fakes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../app/src)

# Module-internal header of the settings service: the tests change the values in use.
set(SETTINGS_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../lib/platform/settings)

target_include_directories(app PRIVATE ${APPLICATION_SOURCE_DIRECTORY} ${SETTINGS_SOURCE_DIRECTORY})
target_sources(app PRIVATE
  src/test_application.c
  src/test_application_update.c
  src/test_gesture_map.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_gesture_map.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_module.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_state_machine.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_update.c
)
