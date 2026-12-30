# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_usb_transport_management)

# The application state channel, which the command policy reads.
set(APPLICATION_SOURCE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../app/src)

# Module-internal headers of the USB transport (groups, commands and errors of the management
# interface) and of the fault service (start-ups and faults simulated by the fault tests).
target_include_directories(app PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/transport/usb
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/platform/fault
)
target_sources(app PRIVATE
  src/management_test.c
  src/test_management.c
  src/test_management_access.c
  src/test_management_fault.c
  src/test_management_image.c
  src/test_management_parameter.c
  src/test_management_password.c
  src/test_management_security_log.c
  src/test_management_token.c
  src/test_management_user_data_erase.c
  src/test_management_version.c
  ${APPLICATION_SOURCE_DIRECTORY}/application_channels.c
)
# The header of image management includes the image header of MCUboot.
target_link_libraries(app PRIVATE MCUBOOT_BOOTUTIL)
