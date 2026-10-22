# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

# Build type: debug.conf by default, release.conf with -DEXTRA_CONF_FILE=release.conf.
if(NOT DEFINED EXTRA_CONF_FILE AND NOT DEFINED CACHE{EXTRA_CONF_FILE})
  set(EXTRA_CONF_FILE debug.conf)
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_app)

target_sources(app PRIVATE
  src/application_channels.c
  src/application_module.c
  src/application_platform.c
  src/application_state_machine.c
  src/main.c
)
