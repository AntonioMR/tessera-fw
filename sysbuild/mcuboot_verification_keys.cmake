# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Configuration script of the MCUboot image (sysbuild IMAGE_CONF_SCRIPT), included after the
# default scripts of sysbuild. Those set BOOT_SIGNATURE_KEY_FILE of MCUboot to the private key
# that signs the application (SB_CONFIG_BOOT_SIGNATURE_KEY_FILE), and the value they write in the
# configuration that sysbuild forces on the image wins over the Kconfig fragments of MCUboot. The
# value written here comes last: MCUboot builds in the keys of
# SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES. The MCUboot of slot S1, a variant of the MCUboot
# image, gets the same value (the build check of the MCUboot configuration covers both slots).

set_config_string(${ZCMAKE_APPLICATION} CONFIG_BOOT_SIGNATURE_KEY_FILE
  "${SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES}"
)
