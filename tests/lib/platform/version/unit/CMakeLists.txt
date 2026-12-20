# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_version_unit)

target_sources(app PRIVATE
  src/test_hardware_revision.c
  src/test_version_bootloader.c
  src/test_version_info.c
)
