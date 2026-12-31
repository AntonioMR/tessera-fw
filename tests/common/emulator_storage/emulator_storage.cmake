# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Content of the device emulators across restarts of native_sim. Include this file from the
# CMakeLists.txt of a test, after find_package(Zephyr): it adds the source and the header to the
# app target. The overlay of the test includes emulator_storage.dtsi, the partition that keeps the
# content. Not a library of tests/common, which needs Ztest: the tests that restart have a main().

target_sources(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/src/emulator_storage.c)
target_include_directories(app PRIVATE ${CMAKE_CURRENT_LIST_DIR}/include)
