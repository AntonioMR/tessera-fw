# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_settings_unit)

# Module-internal header of the settings service: the values and the schema.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/platform/settings
)
target_sources(app PRIVATE
  src/test_settings_service_schema.c
  src/test_settings_service_values.c
)
