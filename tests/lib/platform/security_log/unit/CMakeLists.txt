# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_security_log_unit)

# The logic of the ring of the security event log, without the module and the settings storage.
set(SECURITY_LOG_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/platform/security_log)
target_include_directories(app PRIVATE ${SECURITY_LOG_DIRECTORY})
target_sources(app PRIVATE
  src/test_security_log_ring.c
  ${SECURITY_LOG_DIRECTORY}/security_log_ring.c
)
