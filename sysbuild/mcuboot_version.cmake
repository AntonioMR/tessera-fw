# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Configuration script of the MCUboot image (sysbuild IMAGE_CONF_SCRIPT), included after the
# default scripts of sysbuild: the firmware version of the fw_info structure of MCUboot, which b0
# compares with its monotonic counter, is SB_CONFIG_TESSERA_MCUBOOT_VERSION (docs/versioning.md).
# The MCUboot of slot S1, a variant of the MCUboot image, gets the same value (the build check of
# the version covers both slots).

set_config_int(${ZCMAKE_APPLICATION} CONFIG_FW_INFO_FIRMWARE_VERSION
  ${SB_CONFIG_TESSERA_MCUBOOT_VERSION}
)
