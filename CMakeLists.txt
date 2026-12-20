# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Zephyr module build entry point (see zephyr/module.yml).
# Applications live in app/ and are built with `west build ... app`.

zephyr_include_directories(include)

# Driver classes defined here (__subsystem driver API structures), so that Zephyr generates their
# device API sections. Harmless in the images that do not use them.
zephyr_syscall_header(include/tessera/drivers/bootloader_slots.h)
zephyr_syscall_header(include/tessera/drivers/flash_write_protect.h)
zephyr_syscall_header(include/tessera/drivers/provisioning_data.h)
zephyr_syscall_header(include/tessera/drivers/st25dv.h)
zephyr_syscall_header(include/tessera/drivers/stsafe_a120.h)
zephyr_syscall_header(include/tessera/drivers/system_off_wake_up.h)
zephyr_syscall_header(include/tessera/drivers/vbus_detect.h)

add_subdirectory(drivers)
add_subdirectory(lib)

# Shared test support (FFF globals, mocks). Only in test builds.
add_subdirectory_ifdef(CONFIG_ZTEST tests/common)

# Extra warnings for project code only (docs/coding_standard.md, P6). Zephyr, NCS and the other
# modules keep their own warning set. Warnings are errors through
# CONFIG_COMPILER_WARNINGS_AS_ERRORS (app/prj.conf, and Twister by default).
# The Zephyr, CMSIS and nrfx headers our code includes are compiled with these flags too, which
# excludes -Wundef (they test undefined CONFIG_ symbols), -Wcast-align (CONTAINER_OF()) and
# -Wstrict-prototypes (cbprintf_cb). -Wold-style-definition checks our definitions instead.
set(TESSERA_EXTRA_WARNINGS
  -Wextra
  -Wshadow
  -Wformat=2
  -Wpointer-arith
  -Wvla
  -Wdouble-promotion
  $<$<COMPILE_LANGUAGE:C>:-Wold-style-definition>
  $<$<COMPILE_LANGUAGE:C>:-Wmissing-prototypes>
)

# Every library target defined under this repository, so that a new library gets the warnings
# without opting in. A library built here from third-party sources (STSELib) sets the target
# property TESSERA_THIRD_PARTY and keeps the Zephyr warning set.
function(tessera_collect_library_targets directory result)
  get_property(targets DIRECTORY ${directory} PROPERTY BUILDSYSTEM_TARGETS)
  get_property(subdirectories DIRECTORY ${directory} PROPERTY SUBDIRECTORIES)
  foreach(subdirectory ${subdirectories})
    tessera_collect_library_targets(${subdirectory} subdirectory_targets)
    list(APPEND targets ${subdirectory_targets})
  endforeach()
  set(${result} ${targets} PARENT_SCOPE)
endfunction()

tessera_collect_library_targets(${CMAKE_CURRENT_SOURCE_DIR} tessera_library_targets)
foreach(target ${tessera_library_targets})
  get_target_property(target_type ${target} TYPE)
  get_target_property(third_party ${target} TESSERA_THIRD_PARTY)
  if(target_type MATCHES "^(STATIC_LIBRARY|OBJECT_LIBRARY)$" AND NOT third_party)
    target_compile_options(${target} PRIVATE ${TESSERA_EXTRA_WARNINGS})
  endif()
endforeach()

# The app target holds the application or test suite sources. This module is also loaded by the
# sysbuild images (MCUboot, b0), whose app target is not ours.
cmake_path(IS_PREFIX CMAKE_CURRENT_SOURCE_DIR "${APPLICATION_SOURCE_DIR}" NORMALIZE
  application_is_ours)
if(application_is_ours)
  target_compile_options(app PRIVATE ${TESSERA_EXTRA_WARNINGS})
endif()
