# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Test support shared by the Ztest suites. Only built in test builds (CONFIG_ZTEST).

if(CONFIG_TESSERA_TEST_COMMON)
  zephyr_library_named(tessera_test_common)
  zephyr_library_sources(src/test_common.c)

  add_subdirectory(mocks)
endif()
