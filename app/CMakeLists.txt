# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

# Build type: debug by default, release with -DFILE_SUFFIX=release. Sysbuild passes the suffix to
# every image: the bootloaders take their release fragments from sysbuild/ (b0_release.conf,
# mcuboot_release.conf).
# Under sysbuild the suffix reaches this image only through the sysbuild cache file, which Zephyr
# reads in find_package(), after the configuration files are chosen: read it here.
set(build_type_suffix "${FILE_SUFFIX}")
if(NOT DEFINED FILE_SUFFIX AND DEFINED SYSBUILD_CACHE)
  file(STRINGS "${SYSBUILD_CACHE}" build_type_suffix REGEX "^FILE_SUFFIX:[A-Z]+=")
  string(REGEX REPLACE "^FILE_SUFFIX:[A-Z]+=" "" build_type_suffix "${build_type_suffix}")
endif()
if(NOT DEFINED EXTRA_CONF_FILE AND NOT DEFINED CACHE{EXTRA_CONF_FILE})
  if(build_type_suffix STREQUAL "release")
    set(EXTRA_CONF_FILE release.conf)
  else()
    set(EXTRA_CONF_FILE debug.conf)
  endif()
endif()

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_app)

target_sources(app PRIVATE
  src/application_channels.c
  src/application_gesture_map.c
  src/application_module.c
  src/application_platform.c
  src/application_state_machine.c
  src/application_update.c
  src/main.c
)
