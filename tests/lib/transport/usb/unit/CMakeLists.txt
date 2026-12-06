# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_usb_transport_unit)

# The functions of the USB device stack that put the device on the bus, take it off and report
# the VBUS detection are fakes, and the registration of the message callback is recorded, so that
# the tests send the messages of the device stack themselves. The VBUS report to the power service
# is a fake too.
zephyr_ld_options(
  -Wl,--wrap=usbd_enable
  -Wl,--wrap=usbd_disable
  -Wl,--wrap=usbd_can_detect_vbus
  -Wl,--wrap=usbd_msg_register_cb
  -Wl,--wrap=power_report_vbus
)

# The constants and functions of the CCID protocol, an internal header of the USB transport.
target_include_directories(app PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../../../../lib/transport/usb)

target_sources(app PRIVATE
  src/test_ccid_protocol.c
  src/test_module.c
)
