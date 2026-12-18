# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Sysbuild extension of the tessera module (zephyr/module.yml): hooks that sysbuild calls in every
# sysbuild build of the workspace.

# Before the images are configured: MCUboot gets the verification keys of
# SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES (mcuboot_verification_keys.cmake).
function(${SYSBUILD_CURRENT_MODULE_NAME}_pre_cmake)
  cmake_parse_arguments(PRE_CMAKE "" "" "IMAGES" ${ARGN})

  if(SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES AND (mcuboot IN_LIST PRE_CMAKE_IMAGES))
    set_property(TARGET mcuboot APPEND PROPERTY IMAGE_CONF_SCRIPT
      ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/mcuboot_verification_keys.cmake
    )
  endif()
endfunction()
