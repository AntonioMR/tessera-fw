/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: its content across a restart. The commands are
 * sent directly, bypassing STSELib.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include "stsafe_a120_test.h"

/* Private key slots of the test, one for each curve. */
#define TEST_P256_SLOT 1U
#define TEST_P384_SLOT 2U
#define TEST_P521_SLOT 3U

/* Symmetric key slot of the test. */
#define TEST_SYMMETRIC_SLOT 7U

/* MAC sequence counter of the host session. */
#define TEST_MAC_COUNTER 41U

/* Length of the random bytes that the test asks for. */
#define TEST_RANDOM_LENGTH 16U

/* Digest that the private keys sign. */
static const uint8_t test_digest[32] = {0x9f, 0x86, 0xd0, 0x81, 0x88, 0x4c, 0x7d, 0x65};

/* Host keys: AES-128 MAC and cipher keys. */
static const uint8_t test_host_keys[32] = {0x11, 0x22, 0x33, 0x44};

/* Data of the test. */
static const uint8_t test_zone_data[] = {0xca, 0xfe, 0xf0, 0x0d};

/* Generate Key data of each curve: tag, slot, usage limit, filler, length of the OID and OID. */
static const uint8_t test_generate_p256[] = {0x13, TEST_P256_SLOT, 0xff, 0xff, 0x00, 0x00,
					     0x00, 0x08,           0x2a, 0x86, 0x48, 0xce,
					     0x3d, 0x03,           0x01, 0x07};
static const uint8_t test_generate_p384[] = {0x13, TEST_P384_SLOT, 0xff, 0xff, 0x00, 0x00, 0x00,
					     0x05, 0x2b,           0x81, 0x04, 0x00, 0x22};
static const uint8_t test_generate_p521[] = {0x13, TEST_P521_SLOT, 0xff, 0xff, 0x00, 0x00, 0x00,
					     0x05, 0x2b,           0x81, 0x04, 0x00, 0x23};

/* Last response of the emulator. */
static struct stsafe_a120_test_response test_response;

/* Content of the emulator: too large for the stack. */
static struct stsafe_a120_emulator_content test_content;

/**
 * @brief Send a command and check that it succeeds. Its response is in test_response.
 *
 * @param command Command code.
 * @param data Data of the command.
 * @param length Length of the data.
 */
static void test_command(uint8_t command, const uint8_t *data, size_t length)
{
	zassert_ok(stsafe_a120_test_command(command, data, length, &test_response));
	zassert_equal(test_response.status, STSAFE_A120_EMULATOR_STATUS_OK, "status 0x%02x",
		      test_response.status);
}

/**
 * @brief Sign the digest of the test with a private key slot.
 *
 * The signatures of the emulator are deterministic: the same key gives the same one.
 *
 * @param slot Slot number.
 * @param[out] signature Response to Generate Signature.
 */
static void test_sign(uint8_t slot, struct stsafe_a120_test_response *signature)
{
	uint8_t data[3U + sizeof(test_digest)] = {slot};

	sys_put_be16(sizeof(test_digest), &data[1]);
	memcpy(&data[3], test_digest, sizeof(test_digest));
	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_SIGNATURE, data, sizeof(data));
	*signature = test_response;
}

/** @brief The private keys of every curve, the device key included, sign as before the restart. */
ZTEST(stsafe_a120_emulator_content, test_private_keys_survive_a_restart)
{
	static const uint8_t slots[] = {STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, TEST_P256_SLOT,
					TEST_P384_SLOT, TEST_P521_SLOT};
	static struct stsafe_a120_test_response before[ARRAY_SIZE(slots)];
	static struct stsafe_a120_test_response after;
	struct stsafe_a120_emulator_private_key_slot slot;

	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, test_generate_p256,
		     sizeof(test_generate_p256));
	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, test_generate_p384,
		     sizeof(test_generate_p384));
	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_KEY, test_generate_p521,
		     sizeof(test_generate_p521));
	for (size_t index = 0; index < ARRAY_SIZE(slots); index++) {
		test_sign(slots[index], &before[index]);
	}
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(stsafe_a120_emulator_get_private_key_slot(stsafe_a120_test_emulator,
							     TEST_P256_SLOT, &slot));
	zassert_false(slot.present, "a new device has no key pair in the slot");

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	for (size_t index = 0; index < ARRAY_SIZE(slots); index++) {
		test_sign(slots[index], &after);
		zassert_equal(after.length, before[index].length, "slot %u", slots[index]);
		zassert_mem_equal(after.data, before[index].data, after.length, "slot %u",
				  slots[index]);
	}
	zassert_ok(stsafe_a120_emulator_get_private_key_slot(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_EPHEMERAL_KEY_SLOT, &slot));
	zassert_false(slot.present, "an empty slot stays empty");
}

/** @brief The device key of the content is the one of the restarted device, even if not used. */
ZTEST(stsafe_a120_emulator_content, test_unused_device_key_survives_a_restart)
{
	static struct stsafe_a120_test_response before;
	static struct stsafe_a120_test_response after;

	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	test_sign(STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, &before);

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	test_sign(STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT, &after);
	zassert_mem_equal(after.data, before.data, before.length);
}

/** @brief The data zones, their access conditions and the change rights survive a restart. */
ZTEST(stsafe_a120_emulator_content, test_zones_survive_a_restart)
{
	const uint8_t last_zone = STSAFE_A120_EMULATOR_ZONE_COUNT - 1U;
	const size_t last_offset = STSAFE_A120_EMULATOR_ZONE_11_SIZE - sizeof(test_zone_data);
	struct stsafe_a120_emulator_zone_access_rights rights;
	uint8_t read[sizeof(test_zone_data)];

	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator, last_zone,
						   last_offset, test_zone_data,
						   sizeof(test_zone_data)));
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	test_content.zone_access[STSAFE_A120_TEST_PROTECTED_ZONE] =
		(struct stsafe_a120_emulator_zone_access_rights){
			.read = STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST,
			.read_change_right = false,
			.update = STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER,
			.update_change_right = true,
		};
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator, last_zone, last_offset,
						  read, sizeof(read)));
	zassert_mem_equal(read, test_zone_data, sizeof(read));
	zassert_ok(stsafe_a120_emulator_get_zone_access(stsafe_a120_test_emulator,
							STSAFE_A120_TEST_PROTECTED_ZONE, &rights));
	zassert_equal(rights.read, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST);
	zassert_false(rights.read_change_right);
	zassert_equal(rights.update, STSAFE_A120_EMULATOR_ZONE_ACCESS_NEVER);
	zassert_true(rights.update_change_right);
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	zassert_equal(test_content.zone_access[STSAFE_A120_TEST_PROTECTED_ZONE].read,
		      STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST);
}

/** @brief The host keys, their counter and their provisioning control fields survive a restart. */
ZTEST(stsafe_a120_emulator_content, test_host_keys_survive_a_restart)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	zassert_ok(stsafe_a120_emulator_provision_host_keys(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
		sizeof(test_host_keys), TEST_MAC_COUNTER));
	stsafe_a120_emulator_set_host_key_provisioning(stsafe_a120_test_emulator, false, true);
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_true(slot.provisioned);
	zassert_equal(slot.counter, TEST_MAC_COUNTER);
	zassert_mem_equal(slot.keys, test_host_keys, sizeof(test_host_keys));
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	zassert_false(test_content.plaintext_provisioning_allowed);
	zassert_true(test_content.reprovisioning_allowed);
}

/** @brief The symmetric key slots and their provisioning control fields survive a restart. */
ZTEST(stsafe_a120_emulator_content, test_symmetric_keys_survive_a_restart)
{
	struct stsafe_a120_emulator_symmetric_key_slot slot;

	zassert_ok(stsafe_a120_emulator_set_symmetric_key_provisioning(
		stsafe_a120_test_emulator, TEST_SYMMETRIC_SLOT,
		STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT));
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	test_content.symmetric_keys[TEST_SYMMETRIC_SLOT].present = true;
	test_content.symmetric_keys[TEST_SYMMETRIC_SLOT].type =
		STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256;
	test_content.symmetric_keys[TEST_SYMMETRIC_SLOT].key_length = sizeof(test_host_keys);
	memcpy(test_content.symmetric_keys[TEST_SYMMETRIC_SLOT].key, test_host_keys,
	       sizeof(test_host_keys));
	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	zassert_ok(stsafe_a120_emulator_get_symmetric_key_slot(stsafe_a120_test_emulator,
							       TEST_SYMMETRIC_SLOT, &slot));
	zassert_true(slot.present);
	zassert_equal(slot.type, STSAFE_A120_EMULATOR_SYMMETRIC_KEY_AES_256);
	zassert_mem_equal(slot.key, test_host_keys, sizeof(test_host_keys));

	memset(&test_content, 0, sizeof(test_content));
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	zassert_equal(test_content.symmetric_provisioning[TEST_SYMMETRIC_SLOT][0],
		      STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_PLAINTEXT);
	zassert_mem_equal(test_content.symmetric_keys[TEST_SYMMETRIC_SLOT].key, test_host_keys,
			  sizeof(test_host_keys));
}

/** @brief The random bytes go on after a restart: they are not those of a new device again. */
ZTEST(stsafe_a120_emulator_content, test_random_bytes_do_not_repeat_after_a_restart)
{
	static const uint8_t data[] = {0x00, TEST_RANDOM_LENGTH};
	uint8_t first[TEST_RANDOM_LENGTH];

	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, data, sizeof(data));
	zassert_equal(test_response.length, sizeof(first));
	memcpy(first, test_response.data, sizeof(first));
	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));

	zassert_ok(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content));

	test_command(STSAFE_A120_EMULATOR_COMMAND_GENERATE_RANDOM, data, sizeof(data));
	zassert_true(memcmp(test_response.data, first, sizeof(first)) != 0);
}

/** @brief A content with a curve that the emulator does not have leaves the device unchanged. */
ZTEST(stsafe_a120_emulator_content, test_unknown_curve_is_refused)
{
	uint8_t read[sizeof(test_zone_data)];

	zassert_ok(stsafe_a120_emulator_get_content(stsafe_a120_test_emulator, &test_content));
	test_content.private_keys[0].slot.curve =
		(enum stsafe_a120_emulator_curve)(STSAFE_A120_EMULATOR_CURVE_NIST_P521 + 1);
	zassert_ok(stsafe_a120_emulator_write_zone(stsafe_a120_test_emulator,
						   STSAFE_A120_EMULATOR_DATA_ZONE, 0U,
						   test_zone_data, sizeof(test_zone_data)));

	zassert_equal(stsafe_a120_emulator_set_content(stsafe_a120_test_emulator, &test_content),
		      -EINVAL);

	zassert_ok(stsafe_a120_emulator_read_zone(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_DATA_ZONE, 0U, read, sizeof(read)));
	zassert_mem_equal(read, test_zone_data, sizeof(read));
}

/**
 * @brief Suite setup before each test: a new device, powered.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_content_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
}

/**
 * @brief Suite teardown after each test: a new device, without the power references of the test.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_content_after(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_emulator_content, NULL, NULL, stsafe_a120_emulator_content_before,
	    stsafe_a120_emulator_content_after, NULL);
