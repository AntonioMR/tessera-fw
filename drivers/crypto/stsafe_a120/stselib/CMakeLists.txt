# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# STSELib, the STSAFE-A middleware of STMicroelectronics (BSD-3-Clause), built from its sources.
#
# It is the stselib project of the west manifest, unmodified. It has no Zephyr module description,
# so its directory comes from west, or from STSELIB_DIR when it is set. This directory holds its
# configuration (stse_conf.h) and its platform types (stse_platform_generic.h). The platform layer
# is stsafe_a120_platform.c of the driver.
#
# Only the sources of the services in use are built. A service that needs host-side cryptography
# comes with its platform functions.
#
# Third-party code: it keeps its own coding rules and the Zephyr warning set (TESSERA_THIRD_PARTY).

set(STSELIB_DIR "" CACHE PATH "STSELib sources (default: the stselib project of the west manifest)")

if(NOT STSELIB_DIR)
  if(NOT WEST)
    message(FATAL_ERROR "STSELib: west not found, set STSELIB_DIR to the STSELib sources")
  endif()
  execute_process(
    COMMAND ${WEST} list --format={abspath} stselib
    WORKING_DIRECTORY ${ZEPHYR_BASE}
    OUTPUT_VARIABLE stselib_west_directory
    ERROR_VARIABLE stselib_west_error
    RESULT_VARIABLE stselib_west_result
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if(stselib_west_result)
    message(FATAL_ERROR "STSELib: no stselib project in the west manifest: ${stselib_west_error}")
  endif()
  set(STSELIB_DIR ${stselib_west_directory} CACHE PATH
    "STSELib sources (default: the stselib project of the west manifest)" FORCE)
endif()

if(NOT EXISTS ${STSELIB_DIR}/stselib.h)
  message(FATAL_ERROR "STSELib: no sources in ${STSELIB_DIR}, run west update")
endif()

zephyr_library_named(stselib)
zephyr_library_sources(
  ${STSELIB_DIR}/core/stse_device.c
  ${STSELIB_DIR}/core/stse_frame.c
  ${STSELIB_DIR}/core/stse_generic_typedef.c
  ${STSELIB_DIR}/api/stse_device_management.c
  ${STSELIB_DIR}/api/stse_data_storage.c
  ${STSELIB_DIR}/api/stse_random.c
  ${STSELIB_DIR}/services/stsafea/stsafea_aes.c
  ${STSELIB_DIR}/services/stsafea/stsafea_asymmetric_key_slots.c
  ${STSELIB_DIR}/services/stsafea/stsafea_commands.c
  ${STSELIB_DIR}/services/stsafea/stsafea_data_partition.c
  ${STSELIB_DIR}/services/stsafea/stsafea_derive_keys.c
  ${STSELIB_DIR}/services/stsafea/stsafea_ecc.c
  ${STSELIB_DIR}/services/stsafea/stsafea_echo.c
  ${STSELIB_DIR}/services/stsafea/stsafea_frame_transfer.c
  ${STSELIB_DIR}/services/stsafea/stsafea_host_key_slot.c
  ${STSELIB_DIR}/services/stsafea/stsafea_low_power.c
  ${STSELIB_DIR}/services/stsafea/stsafea_mac.c
  ${STSELIB_DIR}/services/stsafea/stsafea_password.c
  ${STSELIB_DIR}/services/stsafea/stsafea_put_query.c
  ${STSELIB_DIR}/services/stsafea/stsafea_random.c
  ${STSELIB_DIR}/services/stsafea/stsafea_reset.c
  ${STSELIB_DIR}/services/stsafea/stsafea_sessions.c
  ${STSELIB_DIR}/services/stsafea/stsafea_symmetric_key_slots.c
  ${STSELIB_DIR}/services/stsafea/stsafea_timings.c
)
target_include_directories(stselib PUBLIC
  ${STSELIB_DIR}
  ${CMAKE_CURRENT_SOURCE_DIR}
)
set_property(TARGET stselib PROPERTY TESSERA_THIRD_PARTY TRUE)
