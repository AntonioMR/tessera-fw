# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_usb_transport_ccid)

# Internal headers of the USB host stack (the standard requests and the enumerated devices), and
# the constants of the CCID protocol of the USB transport.
target_include_directories(app PRIVATE
  ${ZEPHYR_BASE}/subsys/usb/host
  ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/transport/usb
)

target_sources(app PRIVATE
  src/fake_token.c
  src/test_ccid.c
)
