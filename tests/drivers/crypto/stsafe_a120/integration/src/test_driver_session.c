/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 driver against its emulator: pairing and host session,
 * with the host keys in the emulated provisioning data. STSELib computes the C-MACs, R-MACs and
 * encrypted data; the emulator checks them with its own computation.
 */

#include <errno.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/stsafe_a120.h>

#include "stsafe_a120_bus.h"
#include "stsafe_a120_test.h"

/** Provisioning data of the test devicetree. */
static const struct device *const test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** Host keys of the unit: the host MAC key, then the host cipher key. */
static const uint8_t test_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0xa7, 0x1c, 0x52, 0xe9, 0x30, 0x8b, 0xf6, 0x4d, 0x19, 0xc2, 0x75,
	0x0e, 0xbd, 0x63, 0x98, 0x2f, 0x44, 0xd1, 0x0a, 0xb7, 0x6e, 0x25,
	0xfc, 0x83, 0x5f, 0x3a, 0xe0, 0x17, 0xc9, 0x76, 0x0b, 0x92,
};

/** Host keys of another unit. */
static const uint8_t test_other_host_keys[PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE] = {
	0x0f, 0x0e, 0x0d, 0x0c, 0x0b, 0x0a, 0x09, 0x08, 0x07, 0x06, 0x05,
	0x04, 0x03, 0x02, 0x01, 0x00, 0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5,
	0x96, 0x87, 0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
};

/**
 * @brief Write host keys in the provisioning data of the unit.
 *
 * @param keys Host MAC key, then host cipher key.
 */
static void test_provision_unit(const uint8_t *keys)
{
	zassert_ok(provisioning_data_emulated_write(
		test_provisioning_data, PROVISIONING_DATA_ITEM_STSAFE_A120_HOST_KEYS, keys,
		PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE));
}

/**
 * @brief Write host keys in the emulated device, as for a device paired before the test.
 *
 * @param keys Host MAC key, then host cipher key.
 * @param counter MAC sequence counter.
 */
static void test_pair_device(const uint8_t *keys, uint32_t counter)
{
	zassert_ok(stsafe_a120_emulator_provision_host_keys(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128, keys,
		PROVISIONING_DATA_STSAFE_A120_HOST_KEYS_SIZE, counter));
}

/**
 * @brief Get the host key slot of the emulated device.
 *
 * @param[out] slot Host key slot.
 */
static void test_get_slot(struct stsafe_a120_emulator_host_key_slot *slot)
{
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, slot);
}

/**
 * @brief Get the statistics of the emulator.
 *
 * @param[out] statistics Counters.
 */
static void test_get_statistics(struct stsafe_a120_emulator_statistics *statistics)
{
	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, statistics);
}

/**
 * @brief Require the access condition host for Echo, with or without encryption.
 *
 * @param encrypt Encrypt the command data and the response data.
 */
static void test_protect_echo(bool encrypt)
{
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, encrypt, encrypt));
}

/**
 * @brief Echo a short message through the driver API.
 *
 * @return Result of stsafe_a120_echo(), or -EBADMSG if the message came back different.
 */
static int test_echo(void)
{
	const uint8_t message[] = {0x53, 0x65, 0x73, 0x73, 0x69, 0x6f, 0x6e};
	uint8_t echoed_message[sizeof(message)] = {0};
	int result;

	result =
		stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message, sizeof(message));
	if ((result == 0) && (memcmp(echoed_message, message, sizeof(message)) != 0)) {
		result = -EBADMSG;
	}

	return result;
}

ZTEST(stsafe_a120_driver_session, test_unit_without_host_keys_has_no_session)
{
	struct stsafe_a120_emulator_statistics statistics;

	test_pair_device(test_host_keys, 0);

	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -ENOENT);
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -ENOENT);
	zassert_ok(test_echo(), "free commands work without a session");

	/* A protected command cannot be sent. */
	test_protect_echo(false);
	zassert_equal(test_echo(), -EACCES);

	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs + statistics.invalid_c_macs, 0, "C-MAC sent");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_pair_writes_and_checks_the_host_keys)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);

	zassert_ok(stsafe_a120_pair(stsafe_a120_test_device));

	test_get_slot(&slot);
	zassert_true(slot.provisioned);
	zassert_equal(slot.key_type, STSAFE_A120_EMULATOR_HOST_KEY_AES_128);
	zassert_mem_equal(slot.keys, test_host_keys, sizeof(test_host_keys));
	zassert_equal(slot.counter, 1, "the check is one authenticated Echo");

	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
	test_get_slot(&slot);
	zassert_equal(slot.counter, 2);
	zassert_false(stsafe_a120_holds_host_keys(stsafe_a120_test_device),
		      "host keys left in memory");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_pair_leaves_a_paired_device_untouched)
{
	struct stsafe_a120_emulator_host_key_slot slot;
	struct stsafe_a120_emulator_statistics statistics;

	test_provision_unit(test_host_keys);
	test_pair_device(test_other_host_keys, 7);

	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EALREADY);

	test_get_slot(&slot);
	zassert_mem_equal(slot.keys, test_other_host_keys, sizeof(test_other_host_keys));
	zassert_equal(slot.counter, 7);
	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs + statistics.invalid_c_macs, 0, "C-MAC sent");
}

ZTEST(stsafe_a120_driver_session, test_pair_follows_the_control_fields)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);
	stsafe_a120_emulator_set_host_key_provisioning(stsafe_a120_test_emulator, false, false);

	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EACCES);

	test_get_slot(&slot);
	zassert_false(slot.provisioned);
}

ZTEST(stsafe_a120_driver_session, test_check_of_a_device_without_host_keys)
{
	struct stsafe_a120_emulator_statistics statistics;

	test_provision_unit(test_host_keys);

	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -ENOTCONN);

	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs + statistics.invalid_c_macs, 0, "C-MAC sent");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_refused_c_macs_stop_the_session_until_the_next_boot)
{
	struct stsafe_a120_emulator_statistics statistics;
	struct stsafe_a120_emulator_host_key_slot slot;

	/* The device is paired with another unit. */
	test_provision_unit(test_host_keys);
	test_pair_device(test_other_host_keys, 0);

	for (unsigned int attempt = 0; attempt < CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT;
	     attempt++) {
		zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES,
			      "attempt %u", attempt);
	}

	/* Stopped: no more C-MAC sent. */
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES);
	test_get_statistics(&statistics);
	zassert_equal(statistics.invalid_c_macs, CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT);
	test_get_slot(&slot);
	zassert_false(slot.blocked);

	/* After a boot, the driver tries again. */
	stsafe_a120_forget_device(stsafe_a120_test_device);
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES);
	test_get_statistics(&statistics);
	zassert_equal(statistics.invalid_c_macs,
		      CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT + 1U);
}

ZTEST(stsafe_a120_driver_session, test_valid_c_mac_restarts_the_count_of_refusals)
{
	test_pair_device(test_host_keys, 0);

	/* Wrong keys in the provisioning data, one refusal short of the limit, then right keys. */
	test_provision_unit(test_other_host_keys);
	for (unsigned int attempt = 1; attempt < CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT;
	     attempt++) {
		zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES);
	}
	test_provision_unit(test_host_keys);
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));

	/* The count restarted: the same number of refusals does not stop the session. */
	test_provision_unit(test_other_host_keys);
	for (unsigned int attempt = 1; attempt < CONFIG_TESSERA_STSAFE_A120_C_MAC_REFUSAL_LIMIT;
	     attempt++) {
		zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES);
	}
	test_provision_unit(test_host_keys);
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_protected_command_goes_through_the_session)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 100);
	test_protect_echo(false);

	zassert_ok(test_echo());

	test_get_slot(&slot);
	zassert_equal(slot.counter, 101, "Echo not authenticated");
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_encrypted_command_and_response)
{
	static uint8_t message[STSAFE_A120_ECHO_SIZE_MAX];
	static uint8_t echoed_message[STSAFE_A120_ECHO_SIZE_MAX];
	const size_t lengths[] = {1, 15, 16, 17, 200};
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	test_protect_echo(true);

	for (size_t index = 0; index < sizeof(message); index++) {
		message[index] = (uint8_t)(index * 7U);
	}

	for (size_t index = 0; index < ARRAY_SIZE(lengths); index++) {
		memset(echoed_message, 0, sizeof(echoed_message));
		zassert_ok(stsafe_a120_echo(stsafe_a120_test_device, message, echoed_message,
					    lengths[index]),
			   "%zu bytes", lengths[index]);
		zassert_mem_equal(echoed_message, message, lengths[index], "%zu bytes",
				  lengths[index]);
	}

	test_get_slot(&slot);
	zassert_equal(slot.counter, ARRAY_SIZE(lengths));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_forged_response_is_refused)
{
	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);

	stsafe_a120_emulator_corrupt_next_response_mac(stsafe_a120_test_emulator);
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EBADMSG);

	/* The next command goes on with the counter. */
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_lost_response_leads_to_a_new_reading_of_the_counter)
{
	struct stsafe_a120_emulator_statistics statistics;
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	test_protect_echo(false);

	/* A first call identifies the device and opens the session. */
	zassert_ok(test_echo());

	/* The device counts the command, but its response is corrupted: the driver cannot. */
	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);
	zassert_equal(test_echo(), -EBADMSG);
	test_get_slot(&slot);
	zassert_equal(slot.counter, 2);

	/* The driver reads the counter again before the next protected command. */
	zassert_ok(test_echo());
	test_get_statistics(&statistics);
	zassert_equal(statistics.invalid_c_macs, 0, "counter out of step");
	zassert_equal(statistics.valid_c_macs, 3);
}

ZTEST(stsafe_a120_driver_session, test_unreadable_host_key_slot_is_an_error)
{
	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);

	/* A first call identifies the device, then a failed call leaves the counter unknown. */
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
	stsafe_a120_emulator_corrupt_next_response_mac(stsafe_a120_test_emulator);
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EBADMSG);

	/* The device does not answer the reading of its host key slot, at every retry. */
	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT);
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EIO);
	stsafe_a120_emulator_refuse_next_transfers(stsafe_a120_test_emulator,
						   CONFIG_TESSERA_STSAFE_A120_RETRY_COUNT);
	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EIO);

	/* The device answers again: the session opens. */
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
}

ZTEST(stsafe_a120_driver_session, test_failed_pairing_step_is_reported)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision_unit(test_host_keys);

	/* A first call identifies the device and finds it not paired. */
	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -ENOTCONN);

	/* The answer to the query of the control fields is corrupted: nothing is written. */
	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);
	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EBADMSG);
	test_get_slot(&slot);
	zassert_false(slot.provisioned);

	zassert_ok(stsafe_a120_pair(stsafe_a120_test_device));
}

ZTEST(stsafe_a120_driver_session, test_counter_is_read_once_across_power_cycles)
{
	struct stsafe_a120_emulator_statistics statistics;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);

	/* Identification (3 commands), host key slot, authenticated Echo. */
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
	test_get_statistics(&statistics);
	zassert_equal(statistics.commands, 5);

	/* With runtime power management the device was switched off between the calls. */
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
	zassert_ok(stsafe_a120_check_pairing(stsafe_a120_test_device));
	test_get_statistics(&statistics);
	zassert_equal(statistics.commands, 7);
	zassert_equal(statistics.valid_c_macs, 3);
}

ZTEST(stsafe_a120_driver_session, test_host_keys_other_than_aes_128_stop_the_session)
{
	uint8_t keys[2U * 32U] = {0x5a};
	struct stsafe_a120_emulator_statistics statistics;

	test_provision_unit(test_host_keys);
	zassert_ok(stsafe_a120_emulator_provision_host_keys(stsafe_a120_test_emulator,
							    STSAFE_A120_EMULATOR_HOST_KEY_AES_256,
							    keys, sizeof(keys), 0));

	zassert_equal(stsafe_a120_check_pairing(stsafe_a120_test_device), -EACCES);
	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EALREADY);

	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs + statistics.invalid_c_macs, 0, "C-MAC sent");
}

ZTEST(stsafe_a120_driver_session, test_host_keys_are_erased_after_each_call)
{
	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	test_protect_echo(true);

	zassert_ok(test_echo());
	zassert_false(stsafe_a120_holds_host_keys(stsafe_a120_test_device));

	zassert_equal(stsafe_a120_pair(stsafe_a120_test_device), -EALREADY);
	zassert_false(stsafe_a120_holds_host_keys(stsafe_a120_test_device));

	/* Also after a failed call. */
	stsafe_a120_emulator_corrupt_next_response(stsafe_a120_test_emulator);
	zassert_equal(test_echo(), -EBADMSG);
	zassert_false(stsafe_a120_holds_host_keys(stsafe_a120_test_device));
}

/**
 * @brief Protect a data zone with the host session, as production does for the zones of the
 * keys.
 *
 * @param zone Zone index.
 */
static void test_protect_zone(uint8_t zone)
{
	zassert_ok(stsafe_a120_emulator_set_zone_access(stsafe_a120_test_emulator, zone,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
							STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_zone_protected_by_the_session_is_written_and_read)
{
	static uint8_t content[STSAFE_A120_EMULATOR_DATA_ZONE_SIZE];
	static uint8_t read[STSAFE_A120_EMULATOR_DATA_ZONE_SIZE];
	struct stsafe_a120_emulator_statistics statistics;

	for (size_t index = 0; index < sizeof(content); index++) {
		content[index] = (uint8_t)((index * 13U) ^ (index >> 8));
	}
	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	test_protect_zone(STSAFE_A120_TEST_PROTECTED_ZONE);

	zassert_ok(stsafe_a120_update_zone(stsafe_a120_test_device, STSAFE_A120_TEST_PROTECTED_ZONE,
					   0, content, sizeof(content),
					   STSAFE_A120_PROTECTION_HOST_MAC));
	zassert_ok(stsafe_a120_emulator_read_zone(
		stsafe_a120_test_emulator, STSAFE_A120_TEST_PROTECTED_ZONE, 0, read, sizeof(read)));
	zassert_mem_equal(read, content, sizeof(content));

	memset(read, 0, sizeof(read));
	zassert_ok(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_TEST_PROTECTED_ZONE,
					 0, read, sizeof(read), STSAFE_A120_PROTECTION_HOST_MAC));
	zassert_mem_equal(read, content, sizeof(content));

	/* Each command one frame with its C-MAC: 743 then 257 bytes written, 747 then 253 read. */
	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs, 4);
	zassert_equal(statistics.invalid_c_macs, 0);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_protected_zone_access_needs_the_session)
{
	uint8_t byte = 0x5a;

	test_protect_zone(STSAFE_A120_TEST_PROTECTED_ZONE);

	/* No host keys in the provisioning data. */
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_TEST_PROTECTED_ZONE, 0, &byte, 1,
					      STSAFE_A120_PROTECTION_HOST_MAC),
		      -EACCES);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device,
					    STSAFE_A120_TEST_PROTECTED_ZONE, 0, &byte, 1,
					    STSAFE_A120_PROTECTION_HOST_MAC),
		      -EACCES);

	/* Host keys in the unit, none in the device: not paired. */
	test_provision_unit(test_host_keys);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device,
					    STSAFE_A120_TEST_PROTECTED_ZONE, 0, &byte, 1,
					    STSAFE_A120_PROTECTION_HOST_MAC),
		      -EACCES);

	/* Paired, but the zone read without the protection. */
	test_pair_device(test_host_keys, 0);
	stsafe_a120_forget_device(stsafe_a120_test_device);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device,
					    STSAFE_A120_TEST_PROTECTED_ZONE, 0, &byte, 1,
					    STSAFE_A120_PROTECTION_NONE),
		      -EACCES);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_forged_response_of_a_protected_read_is_refused)
{
	const uint8_t content[] = {0x04, 0x6b, 0x17, 0xd1};
	uint8_t read[sizeof(content)] = {0};

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_DATA_ZONE, 0, content,
						   sizeof(content)));

	stsafe_a120_emulator_corrupt_next_response_mac(stsafe_a120_test_emulator);
	zassert_equal(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					    0, read, sizeof(read), STSAFE_A120_PROTECTION_HOST_MAC),
		      -EBADMSG);

	zassert_ok(stsafe_a120_read_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE, 0,
					 read, sizeof(read), STSAFE_A120_PROTECTION_HOST_MAC));
	zassert_mem_equal(read, content, sizeof(content));
}

/**
 * @brief Check the access conditions of a zone in the emulator.
 *
 * @param zone Zone index.
 * @param read Expected access condition of Read.
 * @param read_change_right Expected change right of Read.
 * @param update Expected access condition of Update.
 * @param update_change_right Expected change right of Update.
 */
static void test_assert_zone_access(uint8_t zone, enum stsafe_a120_emulator_zone_access read,
				    bool read_change_right,
				    enum stsafe_a120_emulator_zone_access update,
				    bool update_change_right)
{
	struct stsafe_a120_emulator_zone_access_rights rights;

	zassert_ok(stsafe_a120_emulator_get_zone_access(stsafe_a120_test_emulator, zone, &rights));
	zassert_equal(rights.read, read, "zone %u: read access %d", zone, rights.read);
	zassert_equal(rights.read_change_right, read_change_right, "zone %u", zone);
	zassert_equal(rights.update, update, "zone %u: update access %d", zone, rights.update);
	zassert_equal(rights.update_change_right, update_change_right, "zone %u", zone);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_zone_access_conditions_are_read_from_the_partition)
{
	struct stsafe_a120_zone_access access;

	zassert_ok(stsafe_a120_read_zone_access(stsafe_a120_test_device,
						STSAFE_A120_EMULATOR_DATA_ZONE, &access));
	zassert_equal(access.read, STSAFE_A120_ACCESS_ALWAYS);
	zassert_true(access.read_change_right);
	zassert_equal(access.update, STSAFE_A120_ACCESS_ALWAYS);
	zassert_true(access.update_change_right);

	/* The certificate zone: never updated, no change right. */
	zassert_ok(stsafe_a120_read_zone_access(stsafe_a120_test_device,
						STSAFE_A120_EMULATOR_CERTIFICATE_ZONE, &access));
	zassert_equal(access.update, STSAFE_A120_ACCESS_NEVER);
	zassert_false(access.update_change_right);

	zassert_equal(stsafe_a120_read_zone_access(stsafe_a120_test_device,
						   STSAFE_A120_EMULATOR_ZONE_COUNT, &access),
		      -ENOENT);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_zone_update_is_restricted_to_the_host_session_for_good)
{
	const uint8_t first_byte = 0x42;
	struct stsafe_a120_emulator_statistics statistics;
	unsigned int commands;
	uint8_t byte = 0;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);
	zassert_ok(stsafe_a120_emulator_write_zone(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DATA_ZONE, 0, &first_byte, 1));

	/* The change rides on an Update of the first byte, written back with its value. */
	zassert_ok(stsafe_a120_restrict_zone_update(
		stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE, STSAFE_A120_ACCESS_HOST));
	test_assert_zone_access(STSAFE_A120_EMULATOR_DATA_ZONE,
				STSAFE_A120_EMULATOR_ZONE_ACCESS_ALWAYS, true,
				STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, false);
	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 0, &byte, 1));
	zassert_equal(byte, first_byte);

	/* Updates now need the host session. */
	zassert_equal(stsafe_a120_update_zone(stsafe_a120_test_device,
					      STSAFE_A120_EMULATOR_DATA_ZONE, 1, &byte, 1,
					      STSAFE_A120_PROTECTION_NONE),
		      -EACCES);
	zassert_ok(stsafe_a120_update_zone(stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE,
					   1, &byte, 1, STSAFE_A120_PROTECTION_HOST_MAC));

	/* Done once: a second call reads the partition and writes nothing. */
	test_get_statistics(&statistics);
	commands = statistics.commands;
	zassert_ok(stsafe_a120_restrict_zone_update(
		stsafe_a120_test_device, STSAFE_A120_EMULATOR_DATA_ZONE, STSAFE_A120_ACCESS_HOST));
	test_get_statistics(&statistics);
	zassert_equal(statistics.commands - commands, 2, "%u commands",
		      statistics.commands - commands);

	/* No way back, and no further change without the change right. */
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_DATA_ZONE,
						       STSAFE_A120_ACCESS_ALWAYS),
		      -EINVAL);
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_DATA_ZONE,
						       STSAFE_A120_ACCESS_NEVER),
		      -EACCES);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_driver_session, test_zone_restriction_follows_the_current_access_conditions)
{
	struct stsafe_a120_emulator_statistics statistics;

	test_provision_unit(test_host_keys);
	test_pair_device(test_host_keys, 0);

	/* A zone already protected, change right held: read and Update through the session. */
	test_protect_zone(STSAFE_A120_TEST_PROTECTED_ZONE);
	zassert_ok(stsafe_a120_restrict_zone_update(
		stsafe_a120_test_device, STSAFE_A120_TEST_PROTECTED_ZONE, STSAFE_A120_ACCESS_HOST));
	test_assert_zone_access(STSAFE_A120_TEST_PROTECTED_ZONE,
				STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, true,
				STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, false);
	test_get_statistics(&statistics);
	zassert_equal(statistics.valid_c_macs, 2);

	/* The certificate zone is already never updated; a counter zone takes no Update. */
	zassert_ok(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						    STSAFE_A120_EMULATOR_CERTIFICATE_ZONE,
						    STSAFE_A120_ACCESS_NEVER));
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_CERTIFICATE_ZONE,
						       STSAFE_A120_ACCESS_HOST),
		      -EINVAL);
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_COUNTER_ZONE,
						       STSAFE_A120_ACCESS_HOST),
		      -EINVAL);

	/* No such zone, no such access condition. */
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_ZONE_COUNT,
						       STSAFE_A120_ACCESS_HOST),
		      -ENOENT);
	zassert_equal(stsafe_a120_restrict_zone_update(stsafe_a120_test_device,
						       STSAFE_A120_EMULATOR_DATA_ZONE,
						       (enum stsafe_a120_access_condition)2),
		      -EINVAL);
}

/**
 * @brief Suite setup before each test: new device in the emulator, unit without provisioning
 * data, and a driver that has just booted.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_session_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	provisioning_data_emulated_erase(test_provisioning_data);
	stsafe_a120_forget_device(stsafe_a120_test_device);
}

/**
 * @brief Suite teardown after each test: release the power references a failed test kept, and
 * erase the provisioning data.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_driver_session_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
	provisioning_data_emulated_erase(test_provisioning_data);
}

ZTEST_SUITE(stsafe_a120_driver_session, NULL, NULL, stsafe_a120_driver_session_before,
	    stsafe_a120_driver_session_after, NULL);
