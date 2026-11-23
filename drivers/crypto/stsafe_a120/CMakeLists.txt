# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

# STSELib, the STSAFE-A middleware, as its own library (target stselib).
add_subdirectory(stselib)

zephyr_library_named(tessera_stsafe_a120)
zephyr_library_sources(
  stsafe_a120.c
  stsafe_a120_platform.c
  stsafe_a120_symmetric.c
)
zephyr_library_include_directories($<TARGET_PROPERTY:stselib,INTERFACE_INCLUDE_DIRECTORIES>)
zephyr_library_sources_ifdef(CONFIG_TESSERA_STSAFE_A120_EMULATOR
  emulator/stsafe_a120_emulator.c
  emulator/stsafe_a120_emulator_symmetric.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_STSAFE_A120_EMULATOR_TEST_PAIRING
  emulator/stsafe_a120_emulator_test_pairing.c
)
