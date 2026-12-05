# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_stsafe_a120_vectors)

include(${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/device_vectors/device_vectors.cmake)
tessera_device_vectors(stsafe_a120 stsafe_a120_vectors)

target_sources(app PRIVATE src/stsafe_a120_vectors.c)
