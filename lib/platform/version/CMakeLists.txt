# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_version)
zephyr_library_sources(version_firmware.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_VERSION hardware_revision.c version.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_VERSION_SHELL version_shell.c)

# MCUboot logs its version information at start-up, through its status hook
# (lib/bootloader/status, which declares the handler).
if(CONFIG_TESSERA_BOOTLOADER_STATUS)
  zephyr_library_sources(version_mcuboot.c)
  zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR}/../../bootloader/status)
endif()

# Version information of the image, generated at every build (scripts/firmware_version.py): the
# generated source is written again only when it changes, so an unchanged build recompiles
# nothing. The record of the version information, for host tools and tests, goes to
# zephyr/tessera_version.json of the image build directory.
set(generated_source ${CMAKE_CURRENT_BINARY_DIR}/version_image_info.c)
set(record ${CMAKE_BINARY_DIR}/zephyr/tessera_version.json)
set(arguments)
if(CONFIG_MCUBOOT)
  # The MCUboot of slot S1, a variant of the MCUboot image, runs from s1_partition.
  dt_chosen(code_partition PROPERTY "zephyr,code-partition")
  dt_nodelabel(s1_partition_path NODELABEL "s1_partition")
  if(s1_partition_path AND ("${code_partition}" STREQUAL "${s1_partition_path}"))
    list(APPEND arguments --image mcuboot_s1)
  else()
    list(APPEND arguments --image mcuboot_s0)
  endif()
  if(DEFINED CONFIG_FW_INFO_FIRMWARE_VERSION)
    list(APPEND arguments --counter ${CONFIG_FW_INFO_FIRMWARE_VERSION})
  endif()
else()
  list(APPEND arguments --image application)
endif()
if("${FILE_SUFFIX}" STREQUAL "release")
  list(APPEND arguments --release)
endif()
# The key check of sysbuild records the signing keys next to the sysbuild cache, before the images
# are built (sysbuild/CMakeLists.txt). Without sysbuild the image is not signed by the build.
if(DEFINED SYSBUILD_CACHE)
  get_filename_component(sysbuild_directory ${SYSBUILD_CACHE} DIRECTORY)
  list(APPEND arguments --signing-keys-record ${sysbuild_directory}/signing_keys.json)
endif()
add_custom_target(tessera_version_image_info
  COMMAND ${PYTHON_EXECUTABLE} ${ZEPHYR_TESSERA_MODULE_DIR}/scripts/firmware_version.py generate
          ${arguments}
          --hardware-revision ${CONFIG_TESSERA_HARDWARE_REVISION}
          --source ${generated_source}
          --record ${record}
  BYPRODUCTS ${generated_source} ${record}
  COMMENT "Version information of the image"
)
zephyr_library_sources(${generated_source})
add_dependencies(tessera_version tessera_version_image_info)
zephyr_library_include_directories(${CMAKE_CURRENT_SOURCE_DIR})

if(CONFIG_TESSERA_VERSION_INFO_IN_ROM_START)
  # After the vector table (sort keys 0x0vectors, 0x1vectors) and before the fw_info structure of
  # an MCUboot built for b0 (sort key 0x200).
  zephyr_linker_sources(ROM_START SORT_KEY 0x100 version_info.ld)
endif()
