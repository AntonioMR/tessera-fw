/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120_emulator
 * @brief STSAFE-A120 emulator: test pairing at start-up, for the native_sim images of the
 * end-to-end tests.
 *
 * Built with CONFIG_TESSERA_STSAFE_A120_EMULATOR_TEST_PAIRING. Before main() runs, it writes fixed
 * test host keys in the emulated provisioning data and in the host key slot of the emulator: the
 * unit is then paired, as after the pairing of a unit in production, and the services use the
 * data zones of the secure element. The option needs both emulators, so no image of the badge has
 * this file.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/init.h>
#include <zephyr/logging/log.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120_emulator.h>

LOG_MODULE_DECLARE(stsafe_a120, CONFIG_TESSERA_STSAFE_A120_LOG_LEVEL);

/** Test host keys: the host MAC key, then the host cipher key. Public: test images only. */
static const uint8_t
	stsafe_a120_emulator_test_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
		0x5e, 0x91, 0x2c, 0xd7, 0x08, 0xb3, 0x6a, 0xf1, 0x47, 0x9e, 0x23,
		0xc5, 0x7b, 0x10, 0xe8, 0x3d, 0x96, 0x4f, 0xa2, 0x0d, 0xd9, 0x61,
		0x38, 0xbe, 0x05, 0x8c, 0xf3, 0x72, 0x1a, 0xe4, 0x5b, 0xc0,
};

/** Emulated provisioning data of the image. */
static const struct device *const stsafe_a120_emulator_test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** Emulator of the secure element of the image. */
static const struct emul *const stsafe_a120_emulator_test_emulator =
	EMUL_DT_GET(DT_COMPAT_GET_ANY_STATUS_OKAY(st_stsafe_a120));

/**
 * @brief Pair the emulated secure element: the same test host keys in the provisioning data and
 * in its host key slot, with the MAC sequence counter at 0.
 *
 * @retval 0       Paired.
 * @retval -ENODEV The emulated provisioning data is not ready.
 * @retval <0      Error of provisioning_data_emulated_write() or of
 *                 stsafe_a120_emulator_provision_host_keys().
 */
static int stsafe_a120_emulator_test_pairing_init(void)
{
	int result;

	if (!device_is_ready(stsafe_a120_emulator_test_provisioning_data)) {
		LOG_ERR("Test pairing: no provisioning data");
		return -ENODEV;
	}

	result = provisioning_data_emulated_write(stsafe_a120_emulator_test_provisioning_data,
						  PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
						  stsafe_a120_emulator_test_host_keys,
						  sizeof(stsafe_a120_emulator_test_host_keys));
	if (result == 0) {
		result = stsafe_a120_emulator_provision_host_keys(
			stsafe_a120_emulator_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128,
			stsafe_a120_emulator_test_host_keys,
			sizeof(stsafe_a120_emulator_test_host_keys), 0U);
	}

	if (result != 0) {
		LOG_ERR("Test pairing failed (%d)", result);
		return result;
	}

	LOG_WRN("Secure element paired with the test host keys");
	return 0;
}

SYS_INIT(stsafe_a120_emulator_test_pairing_init, APPLICATION, CONFIG_APPLICATION_INIT_PRIORITY);
