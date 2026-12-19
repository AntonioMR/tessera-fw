# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_fault_unit)

# Module-internal header of the fault service: the record, the service and the handler.
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/platform/fault
)
target_sources(app PRIVATE
  src/test_fault_record.c
  src/test_fault_service.c
  src/test_fault_supervisor.c
)
