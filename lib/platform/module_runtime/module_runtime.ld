/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <zephyr/linker/iterable_sections.h>

/* Module descriptors, sorted by their numeric start order (MODULE_RUNTIME_DEFINE()). */
ITERABLE_SECTION_ROM_NUMERIC(module_runtime_module, Z_LINK_ITERABLE_SUBALIGN)

/* Listener registrations (MODULE_RUNTIME_LISTENER_DEFINE()). */
ITERABLE_SECTION_ROM(module_runtime_listener, Z_LINK_ITERABLE_SUBALIGN)
