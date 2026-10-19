# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_module_runtime_unit)

# The duplicate-order scenario builds its own source only (testcase.yaml).
if(MODULE_RUNTIME_TEST_DUPLICATE_ORDER)
  target_sources(app PRIVATE src/test_duplicate_order.c)
else()
  target_sources(app PRIVATE src/test_module_runtime.c)
endif()
