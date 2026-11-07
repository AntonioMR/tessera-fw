/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pairing tool of the development units: writes the development host keys
 * (keys/dev/stsafe_a120_host_keys.txt) in the STSAFE-A120, then checks them with an authenticated
 * Echo. The host key slot of the device is written once, for good: a unit paired with these keys
 * stays a development unit. A device that already holds host keys is only checked.
 *
 * Once paired, the tool configures the device as the crypto service does
 * (tessera_crypto_configure_secure_element()), for good too: every symmetric key slot takes keys in
 * plaintext, and the update of zones 1 to 4 and 9 to 11 needs the host session. A step already
 * done is left alone.
 *
 * Until the provisioning data have a backend in the UICR, the keys are held in the emulated
 * provisioning data, in RAM, for the time of the run.
 */

#include <errno.h>
#include <stdint.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120.h>

#include <stsafe_a120_development_host_keys.h>

/** The STSAFE-A120 of the badge. */
static const struct device *const pairing_device = DEVICE_DT_GET(DT_NODELABEL(stsafe));

/** Emulated provisioning data of the image. */
static const struct device *const pairing_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** Development host keys: the host MAC key, then the host cipher key. */
static const uint8_t pairing_host_keys[] = STSAFE_A120_DEVELOPMENT_HOST_KEYS;

BUILD_ASSERT(sizeof(pairing_host_keys) == PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE,
	     "the development host keys are two AES-128 keys");

/** Zones whose update the configuration restricts to the host session, as the crypto service. */
static const uint8_t pairing_restricted_zones[] = {1U, 2U, 3U, 4U, 9U, 10U, 11U};

/**
 * @brief Explain a failure of the pairing or of its check.
 *
 * @param result Error number returned by the driver.
 *
 * @return Explanation for the console.
 */
static const char *pairing_explanation(int result)
{
	switch (result) {
	case -ENOENT:
		return "no host keys in the provisioning data";
	case -ENOTCONN:
		return "the device holds no host keys";
	case -EACCES:
		return "the device refuses plaintext provisioning or the C-MAC: paired with other "
		       "host keys, or host MAC key blocked";
	case -EBADMSG:
		return "corrupted response or wrong R-MAC";
	case -ENODEV:
		return "not an STSAFE-A120, or no answer";
	default:
		return "see the log of the driver";
	}
}

/**
 * @brief Configure the paired device: the plaintext method in every symmetric key slot, the update
 * of the zones of the service restricted to the host session.
 *
 * @retval 0  Configured.
 * @retval <0 Error of the step that failed, reported on the console.
 */
static int pairing_configure(void)
{
	int result;

	for (uint8_t slot = 0; slot < STSAFE_A120_SYMMETRIC_KEY_SLOT_COUNT; slot++) {
		result = stsafe_a120_allow_symmetric_key_plaintext(pairing_device, slot);
		if (result < 0) {
			printk("CONFIGURATION FAILED: symmetric key slot %u (%d)\n", slot, result);
			return result;
		}
	}

	for (size_t index = 0; index < ARRAY_SIZE(pairing_restricted_zones); index++) {
		result = stsafe_a120_restrict_zone_update(
			pairing_device, pairing_restricted_zones[index], STSAFE_A120_ACCESS_HOST);
		if (result < 0) {
			printk("CONFIGURATION FAILED: zone %u (%d)\n",
			       pairing_restricted_zones[index], result);
			return result;
		}
	}

	return 0;
}

/**
 * @brief Pair and configure the development unit, and report the outcome on the console.
 *
 * @return 0.
 */
int main(void)
{
	int result;

	printk("STSAFE-A120 pairing tool, development host keys\n");

	if (!device_is_ready(pairing_device) || !device_is_ready(pairing_provisioning_data)) {
		printk("PAIRING FAILED: device not ready\n");
		return 0;
	}

	result = provisioning_data_emulated_write(pairing_provisioning_data,
						  PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS,
						  pairing_host_keys, sizeof(pairing_host_keys));
	if (result < 0) {
		printk("PAIRING FAILED: provisioning data (%d)\n", result);
		return 0;
	}

	result = stsafe_a120_pair(pairing_device);
	if (result == 0) {
		printk("Paired: the device now holds the development host keys\n");
	} else if (result == -EALREADY) {
		printk("The device already holds host keys: checking them\n");
		result = stsafe_a120_check_pairing(pairing_device);
	}

	if (result != 0) {
		printk("PAIRING FAILED (%d): %s\n", result, pairing_explanation(result));
		return 0;
	}
	printk("PAIRING OK\n");

	if (pairing_configure() == 0) {
		printk("CONFIGURATION OK\n");
	}

	return 0;
}
