# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Sysbuild extension of the tessera module (zephyr/module.yml): hooks that sysbuild calls in every
# sysbuild build of the workspace.

# Before the images are configured: MCUboot gets the verification keys of
# SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES (mcuboot_verification_keys.cmake) and the firmware
# version of SB_CONFIG_TESSERA_MCUBOOT_VERSION (mcuboot_version.cmake).
function(${SYSBUILD_CURRENT_MODULE_NAME}_pre_cmake)
  cmake_parse_arguments(PRE_CMAKE "" "" "IMAGES" ${ARGN})

  if(SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES AND (mcuboot IN_LIST PRE_CMAKE_IMAGES))
    set_property(TARGET mcuboot APPEND PROPERTY IMAGE_CONF_SCRIPT
      ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/mcuboot_verification_keys.cmake
    )
  endif()

  if(SB_CONFIG_TESSERA_MCUBOOT_VERSION AND (mcuboot IN_LIST PRE_CMAKE_IMAGES))
    set_property(TARGET mcuboot APPEND PROPERTY IMAGE_CONF_SCRIPT
      ${CMAKE_CURRENT_FUNCTION_LIST_DIR}/mcuboot_version.cmake
    )
  endif()
endfunction()

# Absolute path of a key file of the configuration, as the SDK reads it: CMake variables expanded,
# a relative path taken from the base directory.
function(tessera_key_path output path base_directory)
  string(CONFIGURE "${path}" path)
  if(NOT IS_ABSOLUTE "${path}")
    set(path "${base_directory}/${path}")
  endif()
  set(${output} "${path}" PARENT_SCOPE)
endfunction()

# Named copies of the images at the end of every build, in images/ of the build directory
# (scripts/firmware_version.py name-images, docs/versioning.md). Called at the end of the configure
# of sysbuild, once the targets of the outputs exist; the arguments carry the values, which the
# variables no longer hold then.
function(tessera_add_named_images python script application images merged_target)
  add_custom_target(tessera_named_images ALL
    COMMAND ${python} ${script} name-images --build-directory ${CMAKE_BINARY_DIR}
            --application ${application}
    COMMENT "Named copies of the images (images/)"
  )
  foreach(target ${images} ${merged_target} dfu_application_zip dfu_mcuboot_zip
                 mcuboot_signed_packaged_target mcuboot_s1_variant_signed_packaged_target)
    if(TARGET ${target})
      add_dependencies(tessera_named_images ${target})
    endif()
  endforeach()
endfunction()

# Once every image is configured, before the build signs anything: check the signing keys of the
# configuration (scripts/check_signing_keys.py, docs/key_management.md). A debug build is signed with
# the development keys of keys/dev/ only; a release build with development keys only, or with
# none. The configure stops when the keys are refused, and the keys are recorded in
# signing_keys.json of the build directory.
function(${SYSBUILD_CURRENT_MODULE_NAME}_post_cmake)
  cmake_parse_arguments(POST_CMAKE "" "" "IMAGES" ${ARGN})

  # The merged image of the device, named after the board target as sysbuild names it
  # (sysbuild_merged_hex.cmake).
  unset(board_target)
  sysbuild_get(board_target IMAGE ${DEFAULT_IMAGE} VAR CONFIG_BOARD_TARGET KCONFIG)
  string(REPLACE "/" "_" board_target "${board_target}")
  cmake_language(EVAL CODE
    "cmake_language(DEFER DIRECTORY [[${CMAKE_SOURCE_DIR}]] CALL tessera_add_named_images
       [[${PYTHON_EXECUTABLE}]] [[${ZEPHYR_TESSERA_MODULE_DIR}/scripts/firmware_version.py]]
       [[${DEFAULT_IMAGE}]] [[${POST_CMAKE_IMAGES}]] [[merged_${board_target}_target]])"
  )

  if(NOT SB_CONFIG_SECURE_BOOT_APPCORE AND NOT SB_CONFIG_BOOTLOADER_MCUBOOT)
    return()
  endif()

  if("${FILE_SUFFIX}" STREQUAL "release")
    set(arguments --build-type release)
  else()
    set(arguments --build-type debug)
  endif()

  # b0: relative paths are taken from the configuration directory of the application, as the SDK
  # does
  if(SB_CONFIG_SECURE_BOOT_APPCORE)
    if(SB_CONFIG_SECURE_BOOT_SIGNING_CUSTOM)
      set(signing_key "${SB_CONFIG_SECURE_BOOT_SIGNING_PUBLIC_KEY}")
    else()
      set(signing_key "${SB_CONFIG_SECURE_BOOT_SIGNING_KEY_FILE}")
    endif()
    if(signing_key)
      tessera_key_path(signing_key "${signing_key}" "${APPLICATION_CONFIG_DIR}")
      list(APPEND arguments --b0-signing-key "${signing_key}")
    else()
      list(APPEND arguments --b0-signing-key-generated)
    endif()

    if("${SB_CONFIG_SECURE_BOOT_PUBLIC_KEY_FILES}" STREQUAL "debug")
      list(APPEND arguments --b0-public-keys debug)
    elseif(SB_CONFIG_SECURE_BOOT_PUBLIC_KEY_FILES)
      string(REPLACE "," ";" public_keys "${SB_CONFIG_SECURE_BOOT_PUBLIC_KEY_FILES}")
      set(public_key_paths)
      foreach(public_key ${public_keys})
        tessera_key_path(public_key "${public_key}" "${APPLICATION_CONFIG_DIR}")
        list(APPEND public_key_paths "${public_key}")
      endforeach()
      string(JOIN "," public_key_paths ${public_key_paths})
      list(APPEND arguments --b0-public-keys "${public_key_paths}")
    endif()
  endif()

  # MCUboot: the keys as the images received them. The signing key of the application is taken
  # from the workspace directory when relative, as the SDK signs; the verification keys are
  # absolute (SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES).
  if(SB_CONFIG_BOOTLOADER_MCUBOOT)
    unset(application_key)
    sysbuild_get(application_key IMAGE ${DEFAULT_IMAGE} VAR CONFIG_MCUBOOT_SIGNATURE_KEY_FILE
                 KCONFIG)
    if(application_key)
      tessera_key_path(application_key "${application_key}" "${WEST_TOPDIR}")
      list(APPEND arguments --mcuboot-signing-key "${application_key}")
    endif()

    unset(verification_keys)
    sysbuild_get(verification_keys IMAGE mcuboot VAR CONFIG_BOOT_SIGNATURE_KEY_FILE KCONFIG)
    string(REPLACE "," ";" verification_key_list "${verification_keys}")
    foreach(verification_key ${verification_key_list})
      if(NOT IS_ABSOLUTE "${verification_key}")
        message(FATAL_ERROR "MCUboot verification key ${verification_key} is not an absolute path: "
                            "start it with \${ZEPHYR_TESSERA_MODULE_DIR} or give the full path "
                            "(SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES)")
      endif()
    endforeach()
    list(APPEND arguments --mcuboot-verification-keys "${verification_keys}")

    unset(key_revocation)
    sysbuild_get(key_revocation IMAGE mcuboot VAR CONFIG_BOOT_KEYS_REVOCATION KCONFIG)
    if(key_revocation)
      list(APPEND arguments --mcuboot-key-revocation)
    endif()
  endif()

  execute_process(
    COMMAND ${PYTHON_EXECUTABLE} ${ZEPHYR_TESSERA_MODULE_DIR}/scripts/check_signing_keys.py
            ${arguments}
            --sdk-keys ${ZEPHYR_MCUBOOT_MODULE_DIR}
            --record ${CMAKE_BINARY_DIR}/signing_keys.json
    RESULT_VARIABLE result
    OUTPUT_VARIABLE warnings
    ERROR_VARIABLE errors
  )
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "${errors}See docs/key_management.md of tessera-fw.")
  endif()
  if(warnings)
    message(WARNING "${warnings}")
  endif()
endfunction()
