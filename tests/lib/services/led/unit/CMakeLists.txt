# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_led_unit)

# Module-internal headers of the LED service.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/services/led
)
target_sources(app PRIVATE
  src/test_indication.c
  src/test_pattern.c
  src/test_usb_session.c
)
