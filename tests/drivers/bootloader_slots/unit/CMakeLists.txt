# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_bootloader_slots_unit)

# The rule of b0, built alone: the nRF backend needs the nRF Connect SDK and the flash of b0.
set(driver_directory ${ZEPHYR_TESSERA_MODULE_DIR}/drivers/bootloader_slots)
target_sources(app PRIVATE src/test_bootloader_slots_b0.c ${driver_directory}/bootloader_slots_b0.c)
target_include_directories(app PRIVATE ${driver_directory})
