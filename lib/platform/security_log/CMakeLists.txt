# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_security_log)
zephyr_library_sources(security_log_channels.c)
zephyr_library_sources_ifdef(CONFIG_TESSERA_SECURITY_LOG_MODULE
  security_log_module.c
  security_log_ring.c
  security_log_storage.c
)
