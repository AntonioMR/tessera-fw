# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_token_integration)

# The channels of the application, which the service reads and observes.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal headers of the token service.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/token
)
target_sources(app PRIVATE
  src/test_module.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
