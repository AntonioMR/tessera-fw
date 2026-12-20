# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_mocks_unit)

target_sources(app PRIVATE
  src/test_fake_bootloader_slots.c
  src/test_fake_gpio.c
  src/test_fake_i2c.c
  src/test_fake_st25dv.c
)
