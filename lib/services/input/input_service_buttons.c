/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup input_service
 * @brief Input service: buttons of the board, from the devicetree.
 *
 * See <tessera/input_service.h>.
 */

#include <stddef.h>

#include <zephyr/devicetree.h>
#include <zephyr/sys/util.h>

#include <tessera/input_service.h>

/**
 * @brief Number of buttons of the board.
 *
 * A constant of the devicetree: BOOT, and USER when the board has a user_button node.
 *
 * @return 1 (BOOT) or 2 (BOOT and USER).
 */
size_t input_service_button_count(void)
{
	return COND_CODE_1(DT_NODE_HAS_STATUS_OKAY(DT_NODELABEL(user_button)), (2U), (1U));
}
