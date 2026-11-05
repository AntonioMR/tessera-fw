/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Integration tests of the STSAFE-A120 emulator: host key slot and host session. The tests build
 * protected commands themselves, with PSA, as STSELib encodes them, send them on the bus directly
 * and check the responses; the driver only powers the device.
 *
 * Session scheme (STSELib, services/stsafea/stsafea_sessions.c): AES-CMAC with the host MAC key,
 * truncated to 4 bytes, over a subject block (MAC sequence counter most significant byte first,
 * subject, 0x80, zeros) and the frame. Encrypted data: AES-CBC with the host cipher key, padded
 * with 0x80 and zeros, under the AES-ECB encryption of a subject block as initial value.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/drivers/i2c.h>
#include <zephyr/kernel.h>
#include <zephyr/pm/device_runtime.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <psa/crypto.h>

#include "stsafe_a120_test.h"

/** AES block, and size of one AES-128 host key. */
#define TEST_BLOCK_SIZE 16U
#define TEST_KEY_SIZE   16U

/** Protection bits that STSELib sets on a command of the host session. */
#define TEST_PROTECTION                                                                            \
	(STSAFE_A120_EMULATOR_PROTECTION_COMMAND_MAC |                                             \
	 STSAFE_A120_EMULATOR_PROTECTION_RESPONSE_MAC | STSAFE_A120_EMULATOR_PROTECTION_HOST)

/** Subjects of the subject block. */
#define TEST_SUBJECT_COMMAND_MAC         0x00U
#define TEST_SUBJECT_RESPONSE_MAC        0x40U
#define TEST_SUBJECT_COMMAND_ENCRYPTION  0x80U
#define TEST_SUBJECT_RESPONSE_ENCRYPTION 0xc0U

/** Read and Update option without change of access condition. */
#define TEST_OPTION 0x00U

/** Host keys of the tests: the host MAC key, then the host cipher key. */
static const uint8_t test_host_keys[2U * TEST_KEY_SIZE] = {
	0x3d, 0x81, 0x5a, 0xc6, 0x07, 0xe2, 0x94, 0x1f, 0xb8, 0x6c, 0x23,
	0xd0, 0x4e, 0x97, 0x15, 0xaa, 0x62, 0x0b, 0xf4, 0x39, 0xc1, 0x8e,
	0x57, 0x2d, 0xe8, 0x70, 0x13, 0xbc, 0x46, 0x9f, 0xd5, 0x0a,
};

/** Response of the current test. */
static struct stsafe_a120_test_response test_response;

/** Command frame of the last protected command, kept to send it again. */
static uint8_t test_frame[STSAFE_A120_TEST_COMMAND_SIZE_MAX + 1U];

/** Length of the command frame of the last protected command. */
static size_t test_frame_length;

/** First bytes of the last protected command as sent: code with protection, extended code. */
static uint8_t test_sent_header[2];

/** Number of first bytes. */
static size_t test_sent_header_length;

/** Data of the last protected command as sent, encrypted or not, without the C-MAC. */
static uint8_t test_sent_data[STSAFE_A120_TEST_FRAME_SIZE_MAX];

/** Length of the data of the last protected command. */
static size_t test_sent_data_length;

/** Input of a MAC: subject block, then the frame bytes. */
static uint8_t test_mac_input[TEST_BLOCK_SIZE + (2U * STSAFE_A120_TEST_COMMAND_SIZE_MAX)];

/** Output of a cipher operation. */
static uint8_t test_cipher_output[STSAFE_A120_TEST_FRAME_SIZE_MAX + TEST_BLOCK_SIZE];

/**
 * @brief Import an AES-128 key of the tests as a volatile PSA key.
 *
 * @param key Key material.
 * @param usage Usage of the key.
 * @param algorithm Algorithm of the key.
 *
 * @return Identifier of the key.
 */
static psa_key_id_t test_import_key(const uint8_t *key, psa_key_usage_t usage,
				    psa_algorithm_t algorithm)
{
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key_identifier = PSA_KEY_ID_NULL;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(TEST_KEY_SIZE));
	psa_set_key_usage_flags(&attributes, usage);
	psa_set_key_algorithm(&attributes, algorithm);
	zassert_equal(psa_import_key(&attributes, key, TEST_KEY_SIZE, &key_identifier),
		      PSA_SUCCESS);
	psa_reset_key_attributes(&attributes);

	return key_identifier;
}

/**
 * @brief Fill a subject block.
 *
 * @param[out] block Subject block, one AES block.
 * @param counter MAC sequence counter.
 * @param subject Subject.
 */
static void test_subject_block(uint8_t *block, uint32_t counter, uint8_t subject)
{
	memset(block, 0, TEST_BLOCK_SIZE);
	sys_put_be32(counter, block);
	block[4] = subject;
	block[5] = 0x80;
}

/**
 * @brief Compute a session MAC over the subject block and the input placed after it in
 * test_mac_input.
 *
 * @param counter MAC sequence counter.
 * @param subject C-MAC or R-MAC subject.
 * @param length Length of the input after the subject block.
 * @param[out] mac MAC, STSAFE_A120_EMULATOR_MAC_SIZE bytes.
 */
static void test_session_mac(uint32_t counter, uint8_t subject, size_t length, uint8_t *mac)
{
	psa_key_id_t key =
		test_import_key(test_host_keys, PSA_KEY_USAGE_SIGN_MESSAGE, PSA_ALG_CMAC);
	uint8_t full_mac[TEST_BLOCK_SIZE];
	size_t mac_length = 0;

	test_subject_block(test_mac_input, counter, subject);
	zassert_equal(psa_mac_compute(key, PSA_ALG_CMAC, test_mac_input, TEST_BLOCK_SIZE + length,
				      full_mac, sizeof(full_mac), &mac_length),
		      PSA_SUCCESS);
	zassert_equal(psa_destroy_key(key), PSA_SUCCESS);
	memcpy(mac, full_mac, STSAFE_A120_EMULATOR_MAC_SIZE);
}

/**
 * @brief Encrypt or decrypt session data in place with the CBC mode of PSA.
 *
 * @param counter MAC sequence counter of the subject block.
 * @param subject Command or response encryption subject.
 * @param encrypt True to encrypt, false to decrypt.
 * @param[in,out] buffer Data, whole blocks.
 * @param length Length of the data.
 */
static void test_session_cipher(uint32_t counter, uint8_t subject, bool encrypt, uint8_t *buffer,
				size_t length)
{
	psa_key_id_t ecb_key = test_import_key(&test_host_keys[TEST_KEY_SIZE],
					       PSA_KEY_USAGE_ENCRYPT, PSA_ALG_ECB_NO_PADDING);
	psa_key_id_t cbc_key = test_import_key(
		&test_host_keys[TEST_KEY_SIZE],
		encrypt ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT, PSA_ALG_CBC_NO_PADDING);
	psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
	uint8_t block[TEST_BLOCK_SIZE];
	uint8_t initial_value[TEST_BLOCK_SIZE];
	size_t produced = 0;
	size_t output_length = 0;

	test_subject_block(block, counter, subject);
	zassert_equal(psa_cipher_encrypt(ecb_key, PSA_ALG_ECB_NO_PADDING, block, sizeof(block),
					 initial_value, sizeof(initial_value), &output_length),
		      PSA_SUCCESS);

	zassert_equal(
		encrypt ? psa_cipher_encrypt_setup(&operation, cbc_key, PSA_ALG_CBC_NO_PADDING)
			: psa_cipher_decrypt_setup(&operation, cbc_key, PSA_ALG_CBC_NO_PADDING),
		PSA_SUCCESS);
	zassert_equal(psa_cipher_set_iv(&operation, initial_value, sizeof(initial_value)),
		      PSA_SUCCESS);
	zassert_equal(psa_cipher_update(&operation, buffer, length, test_cipher_output,
					sizeof(test_cipher_output), &output_length),
		      PSA_SUCCESS);
	produced = output_length;
	zassert_equal(psa_cipher_finish(&operation, &test_cipher_output[produced],
					sizeof(test_cipher_output) - produced, &output_length),
		      PSA_SUCCESS);
	produced += output_length;
	zassert_equal(produced, length);
	memcpy(buffer, test_cipher_output, length);

	zassert_equal(psa_destroy_key(ecb_key), PSA_SUCCESS);
	zassert_equal(psa_destroy_key(cbc_key), PSA_SUCCESS);
}

/**
 * @brief MAC sequence counter of the emulator.
 *
 * @return Counter of the host key slot.
 */
static uint32_t test_counter(void)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);

	return slot.counter;
}

/**
 * @brief Check the status of the response, the absence of data on an error, and its CRC.
 *
 * @param status Expected status.
 */
static void test_assert_status(uint8_t status)
{
	zassert_equal(test_response.status, status, "status 0x%02x instead of 0x%02x",
		      test_response.status, status);
	zassert_true(test_response.crc_is_valid, "wrong CRC");
	if (status != STSAFE_A120_EMULATOR_STATUS_OK) {
		zassert_equal(test_response.length, 0, "data in an error response");
	}
}

/**
 * @brief Send the last command frame again and read the response.
 */
static void test_send_frame(void)
{
	zassert_ok(i2c_write_dt(&stsafe_a120_test_bus, test_frame, test_frame_length));
	k_sleep(K_MSEC(STSAFE_A120_TEST_PROCESSING_TIME_MAX_MS));
	zassert_ok(stsafe_a120_test_read_response(&test_response));
}

/**
 * @brief Send a command of the host session and read its response.
 *
 * The C-MAC is computed with the counter of the emulator; the data is encrypted with the counter
 * after the command.
 *
 * @param command Command code.
 * @param data Data of the command in plaintext, or NULL when there is none.
 * @param length Length of the data.
 * @param encrypt Encrypt the data.
 * @param corrupt_mac Send a C-MAC with a wrong bit.
 */
static void test_send_protected(uint8_t command, const uint8_t *data, size_t length, bool encrypt,
				bool corrupt_mac)
{
	static uint8_t frame_data[STSAFE_A120_TEST_FRAME_SIZE_MAX + 1U];
	const uint32_t counter = test_counter();
	uint8_t mac[STSAFE_A120_EMULATOR_MAC_SIZE];
	size_t input_length = 0;

	test_sent_header[0] = command | TEST_PROTECTION;
	test_sent_header_length = 1U;

	if (length > 0U) {
		memcpy(test_sent_data, data, length);
	}
	test_sent_data_length = length;
	if (encrypt) {
		test_sent_data_length = ROUND_UP(length + 1U, TEST_BLOCK_SIZE);
		test_sent_data[length] = 0x80;
		memset(&test_sent_data[length + 1U], 0, test_sent_data_length - length - 1U);
		test_session_cipher(counter + 1U, TEST_SUBJECT_COMMAND_ENCRYPTION, true,
				    test_sent_data, test_sent_data_length);
	}

	/* C-MAC input: 0x00, first bytes, data length, data. */
	test_mac_input[TEST_BLOCK_SIZE + input_length++] = 0x00;
	memcpy(&test_mac_input[TEST_BLOCK_SIZE + input_length], test_sent_header,
	       test_sent_header_length);
	input_length += test_sent_header_length;
	sys_put_be16((uint16_t)test_sent_data_length,
		     &test_mac_input[TEST_BLOCK_SIZE + input_length]);
	input_length += sizeof(uint16_t);
	memcpy(&test_mac_input[TEST_BLOCK_SIZE + input_length], test_sent_data,
	       test_sent_data_length);
	input_length += test_sent_data_length;
	test_session_mac(counter, TEST_SUBJECT_COMMAND_MAC, input_length, mac);
	if (corrupt_mac) {
		mac[0] ^= 0x01U;
	}

	memcpy(frame_data, test_sent_data, test_sent_data_length);
	memcpy(&frame_data[test_sent_data_length], mac, sizeof(mac));
	test_frame_length = stsafe_a120_test_build_command(
		test_sent_header[0], frame_data, test_sent_data_length + sizeof(mac), test_frame);

	test_send_frame();
}

/**
 * @brief Check the R-MAC at the end of the response data, computed with the counter after the
 * last protected command.
 *
 * @param counter MAC sequence counter after the command.
 *
 * @retval true  Valid R-MAC.
 * @retval false Wrong R-MAC, or no room for one.
 */
static bool test_response_mac_is_valid(uint32_t counter)
{
	uint8_t mac[STSAFE_A120_EMULATOR_MAC_SIZE];
	size_t data_length;
	size_t input_length = 0;

	if (test_response.length < STSAFE_A120_EMULATOR_MAC_SIZE) {
		return false;
	}
	data_length = test_response.length - STSAFE_A120_EMULATOR_MAC_SIZE;

	/* R-MAC input: 0x80, the command as for the C-MAC, the status, the response data. */
	test_mac_input[TEST_BLOCK_SIZE + input_length++] = 0x80;
	memcpy(&test_mac_input[TEST_BLOCK_SIZE + input_length], test_sent_header,
	       test_sent_header_length);
	input_length += test_sent_header_length;
	sys_put_be16((uint16_t)test_sent_data_length,
		     &test_mac_input[TEST_BLOCK_SIZE + input_length]);
	input_length += sizeof(uint16_t);
	memcpy(&test_mac_input[TEST_BLOCK_SIZE + input_length], test_sent_data,
	       test_sent_data_length);
	input_length += test_sent_data_length;
	test_mac_input[TEST_BLOCK_SIZE + input_length++] = test_response.status;
	sys_put_be16((uint16_t)data_length, &test_mac_input[TEST_BLOCK_SIZE + input_length]);
	input_length += sizeof(uint16_t);
	memcpy(&test_mac_input[TEST_BLOCK_SIZE + input_length], test_response.data, data_length);
	input_length += data_length;

	test_session_mac(counter, TEST_SUBJECT_RESPONSE_MAC, input_length, mac);

	return memcmp(mac, &test_response.data[data_length], sizeof(mac)) == 0;
}

/**
 * @brief Provision the host keys of the tests in the emulator.
 *
 * @param counter MAC sequence counter.
 */
static void test_provision(uint32_t counter)
{
	zassert_ok(stsafe_a120_emulator_provision_host_keys(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
		sizeof(test_host_keys), counter));
}

/**
 * @brief Send Write host key in plaintext, without protection, and read its response.
 *
 * @param key_type Key type byte.
 * @param keys Host keys.
 * @param length Length of the host keys.
 */
static void test_write_host_keys(uint8_t key_type, const uint8_t *keys, size_t length)
{
	static uint8_t data[1U + 4U + STSAFE_A120_EMULATOR_HOST_KEYS_SIZE_MAX + 1U];

	data[0] = STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT;
	memset(&data[1], 0, 3);
	data[4] = key_type;
	memcpy(&data[5], keys, length);

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, data,
					    5U + length, &test_response));
}

/**
 * @brief Send a Query command without protection and read its response.
 *
 * @param tag Subject tag.
 */
static void test_query(uint8_t tag)
{
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_QUERY, &tag, 1U,
					    &test_response));
}

ZTEST(stsafe_a120_emulator_session, test_new_device_has_an_empty_host_key_slot)
{
	const uint8_t empty_slot[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

	test_query(STSAFE_A120_EMULATOR_QUERY_HOST_KEY_SLOT);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(empty_slot));
	zassert_mem_equal(test_response.data, empty_slot, sizeof(empty_slot));

	/* SPL05: plaintext allowed, reprovisioning forbidden, change right available. */
	test_query(STSAFE_A120_EMULATOR_QUERY_HOST_KEY_PROVISIONING);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 2);
	zassert_equal(test_response.data[0], BIT(1) | BIT(3));
	zassert_equal(test_response.data[1], 0x00);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_plaintext_write_provisions_the_slot_once)
{
	const uint8_t other_keys[sizeof(test_host_keys)] = {0x11};
	const uint8_t provisioned_slot[] = {0x01, 0x00, 0x00, 0x00, 0x00, 0x00};
	struct stsafe_a120_emulator_host_key_slot slot;

	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
			     sizeof(test_host_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_true(slot.provisioned);
	zassert_equal(slot.key_type, STSAFE_A120_EMULATOR_HOST_KEY_AES_128);
	zassert_mem_equal(slot.keys, test_host_keys, sizeof(test_host_keys));
	zassert_equal(slot.counter, 0);

	test_query(STSAFE_A120_EMULATOR_QUERY_HOST_KEY_SLOT);
	zassert_mem_equal(test_response.data, provisioned_slot, sizeof(provisioned_slot));

	/* Reprovisioning is forbidden: the keys stay. */
	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_128, other_keys, sizeof(other_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_mem_equal(slot.keys, test_host_keys, sizeof(test_host_keys));
}

ZTEST(stsafe_a120_emulator_session, test_plaintext_write_follows_the_control_fields)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	stsafe_a120_emulator_set_host_key_provisioning(stsafe_a120_test_emulator, false, false);
	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
			     sizeof(test_host_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_false(slot.provisioned);

	/* Reprovisioning allowed: a second write replaces the keys and restarts the counter. */
	stsafe_a120_emulator_set_host_key_provisioning(stsafe_a120_test_emulator, true, true);
	test_provision(7);
	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
			     sizeof(test_host_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_counter(), 0);
}

ZTEST(stsafe_a120_emulator_session, test_plaintext_write_checks_the_key_length)
{
	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_128, test_host_keys,
			     sizeof(test_host_keys) - 1U);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	test_write_host_keys(STSAFE_A120_EMULATOR_HOST_KEY_AES_256, test_host_keys,
			     sizeof(test_host_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	test_write_host_keys(0x02, test_host_keys, sizeof(test_host_keys));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_valid_c_mac_is_accepted_with_an_r_mac)
{
	const uint8_t message[] = {0xde, 0xad, 0xbe, 0xef, 0x01};
	struct stsafe_a120_emulator_statistics statistics;

	test_provision(41);

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(message) + STSAFE_A120_EMULATOR_MAC_SIZE);
	zassert_mem_equal(test_response.data, message, sizeof(message));
	zassert_equal(test_counter(), 42, "counter not incremented");
	zassert_true(test_response_mac_is_valid(42), "wrong R-MAC");
	zassert_false(test_response_mac_is_valid(41), "R-MAC with the counter before the command");

	stsafe_a120_emulator_get_statistics(stsafe_a120_test_emulator, &statistics);
	zassert_equal(statistics.valid_c_macs, 1);
	zassert_equal(statistics.invalid_c_macs, 0);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_wrong_c_mac_is_refused_without_execution)
{
	const uint8_t content[] = {0x5a};
	uint8_t written = 0;
	uint8_t data[] = {TEST_OPTION, STSAFE_A120_EMULATOR_DATA_ZONE, 0x00, 0x00, content[0]};
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision(0);

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_UPDATE, data, sizeof(data), false, true);

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC);
	zassert_ok(stsafe_a120_emulator_read_zone(stsafe_a120_test_emulator,
						  STSAFE_A120_EMULATOR_DATA_ZONE, 0, &written, 1));
	zassert_equal(written, 0x00, "command executed");
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_equal(slot.counter, 0, "counter incremented");
	zassert_equal(slot.consecutive_invalid_c_macs, 1);

	/* A valid C-MAC clears the count of wrong ones. */
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_UPDATE, data, sizeof(data), false, false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_equal(slot.consecutive_invalid_c_macs, 0);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_replayed_command_is_refused)
{
	const uint8_t message[] = {0x42};

	test_provision(0);
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	/* The same frame again, as an attacker who recorded the bus would send it: the counter has
	 * moved on, so its C-MAC is no longer valid.
	 */
	test_send_frame();
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC);
	zassert_equal(test_counter(), 1);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_fifty_wrong_c_macs_block_the_host_mac_key)
{
	const uint8_t message[] = {0x42};
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision(0);

	for (unsigned int attempt = 1; attempt < STSAFE_A120_EMULATOR_C_MAC_FAILURE_LIMIT;
	     attempt++) {
		test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message),
				    false, true);
		test_assert_status(STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC);
	}
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_false(slot.blocked, "blocked before the limit");

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    true);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INVALID_C_MAC);
	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_true(slot.blocked);
	zassert_equal(slot.consecutive_invalid_c_macs, STSAFE_A120_EMULATOR_C_MAC_FAILURE_LIMIT);

	/* Even a valid C-MAC is refused now. */
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_KEY_BLOCKED);
}

ZTEST(stsafe_a120_emulator_session, test_c_mac_needs_provisioned_host_keys)
{
	const uint8_t message[] = {0x42};

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_KEY_NOT_FOUND);
}

ZTEST(stsafe_a120_emulator_session, test_counter_at_its_maximum_refuses_c_macs)
{
	const uint8_t message[] = {0x42};

	test_provision(STSAFE_A120_EMULATOR_MAC_COUNTER_MAX - 1U);
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_MAC_COUNTER_MAXIMUM_REACHED);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_host_access_condition_needs_a_c_mac)
{
	const uint8_t message[] = {0x42};

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, false, false));

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);

	/* The record follows the change. */
	test_query(STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION);
	zassert_equal(test_response.data[2], STSAFE_A120_EMULATOR_COMMAND_ECHO);
	zassert_equal(test_response.data[3], STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST);

	/* Never: not even with a C-MAC. */
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_NEVER, false, false));
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);

	zassert_equal(stsafe_a120_emulator_set_command_authorization(
			      stsafe_a120_test_emulator, 0x1e, 0,
			      STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, false, false),
		      -ENOENT);
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_protected_zone_is_granted_with_a_c_mac)
{
	const uint8_t content[] = {0x0f, 0x1e, 0x2d};
	uint8_t update[4 + sizeof(content)] = {TEST_OPTION, STSAFE_A120_TEST_PROTECTED_ZONE};
	uint8_t read[] = {TEST_OPTION, STSAFE_A120_TEST_PROTECTED_ZONE, 0, 8, 0, sizeof(content)};

	zassert_ok(stsafe_a120_emulator_set_zone_access(
		stsafe_a120_test_emulator, STSAFE_A120_TEST_PROTECTED_ZONE,
		STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST, STSAFE_A120_EMULATOR_ZONE_ACCESS_HOST));
	test_provision(0);
	sys_put_be16(8, &update[2]);
	memcpy(&update[4], content, sizeof(content));

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_UPDATE, update, sizeof(update), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, STSAFE_A120_EMULATOR_MAC_SIZE, "no R-MAC alone");
	zassert_true(test_response_mac_is_valid(1));

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_READ, read, sizeof(read), false, false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_mem_equal(test_response.data, content, sizeof(content));
	zassert_true(test_response_mac_is_valid(2));
}

/** @verifies SW-09 */
ZTEST(stsafe_a120_emulator_session, test_encrypted_command_and_response)
{
	const uint8_t message[20] = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23,
				     0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xaa, 0xbb, 0xcc, 0xdd};
	uint8_t plaintext[32];

	test_provision(1000);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, true, true));

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), true,
			    false);

	/* 20 bytes, padded to 32, then the R-MAC over the encrypted bytes. */
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, 32U + STSAFE_A120_EMULATOR_MAC_SIZE);
	zassert_true(test_response_mac_is_valid(1001));
	zassert_true(memcmp(test_response.data, message, sizeof(message)) != 0,
		     "response in plaintext");

	memcpy(plaintext, test_response.data, sizeof(plaintext));
	test_session_cipher(1001, TEST_SUBJECT_RESPONSE_ENCRYPTION, false, plaintext,
			    sizeof(plaintext));
	zassert_mem_equal(plaintext, message, sizeof(message));
	zassert_equal(plaintext[sizeof(message)], 0x80, "no padding start");
	for (size_t index = sizeof(message) + 1U; index < sizeof(plaintext); index++) {
		zassert_equal(plaintext[index], 0x00, "padding byte %zu", index);
	}
}

ZTEST(stsafe_a120_emulator_session, test_encrypted_response_of_whole_blocks_gets_a_padding_block)
{
	const uint8_t message[TEST_BLOCK_SIZE] = {0x01, 0x02, 0x03};
	uint8_t plaintext[2U * TEST_BLOCK_SIZE];

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE, false, true));

	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);

	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_equal(test_response.length, sizeof(plaintext) + STSAFE_A120_EMULATOR_MAC_SIZE);
	memcpy(plaintext, test_response.data, sizeof(plaintext));
	test_session_cipher(1, TEST_SUBJECT_RESPONSE_ENCRYPTION, false, plaintext,
			    sizeof(plaintext));
	zassert_mem_equal(plaintext, message, sizeof(message));
	zassert_equal(plaintext[TEST_BLOCK_SIZE], 0x80);
}

ZTEST(stsafe_a120_emulator_session, test_encrypted_command_with_a_wrong_padding_is_refused)
{
	const uint8_t message[TEST_BLOCK_SIZE] = {0x00};

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, true, false));

	/* A block of zeros sent as the encrypted data: it decrypts to bytes without padding. */
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR);

	/* Encrypted data that is not made of whole blocks. */
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, 5, false, false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR);
}

ZTEST(stsafe_a120_emulator_session, test_encrypted_command_without_a_padding_start_is_refused)
{
	uint8_t ciphertext[TEST_BLOCK_SIZE] = {0};

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, true, false));

	/* A block that decrypts to zeros only: no 0x80 to start the padding. */
	test_session_cipher(test_counter() + 1U, TEST_SUBJECT_COMMAND_ENCRYPTION, true, ciphertext,
			    sizeof(ciphertext));
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, ciphertext, sizeof(ciphertext),
			    false, false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_DECRYPTION_ERROR);
}

ZTEST(stsafe_a120_emulator_session, test_response_too_long_for_its_protection_is_refused)
{
	static uint8_t message[740];

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE, false, true));

	/* 740 bytes padded to 752, and the R-MAC: beyond the 751 bytes of a response. */
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_BUFFER_LENGTH_EXCEEDED);
}

ZTEST(stsafe_a120_emulator_session, test_malformed_frames_of_the_session_are_refused)
{
	const uint8_t padding_only[] = {STSAFE_A120_EMULATOR_EXTENDED_WRITE_HOST_KEY_PLAINTEXT,
					0x00, 0x00, 0x00, 0x00};
	const uint8_t shorter_than_a_mac[] = {0x01, 0x02, 0x03};

	/* Extended command prefix without the extended command code. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, NULL, 0,
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Write host key with the padding and the key type, but no keys. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, padding_only,
					    sizeof(padding_only), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);

	/* Extended command not modelled. */
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_EXTENDED, &(uint8_t){0x08},
					    1, &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);

	/* Protected command with fewer bytes than a C-MAC. */
	test_provision(0);
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO | TEST_PROTECTION,
					    shorter_than_a_mac, sizeof(shorter_than_a_mac),
					    &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_INCONSISTENT_COMMAND_DATA);
}

ZTEST(stsafe_a120_emulator_session, test_encryption_needs_the_host_session)
{
	const uint8_t message[] = {0x42};

	test_provision(0);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_ECHO, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE, false, true));

	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO, message,
					    sizeof(message), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_ACCESS_CONDITION_NOT_SATISFIED);
}

ZTEST(stsafe_a120_emulator_session, test_partial_protection_is_not_supported)
{
	const uint8_t message[] = {0x42, 0x00, 0x00, 0x00, 0x00};

	test_provision(0);
	zassert_ok(stsafe_a120_test_command(STSAFE_A120_EMULATOR_COMMAND_ECHO |
						    STSAFE_A120_EMULATOR_PROTECTION_COMMAND_MAC,
					    message, sizeof(message), &test_response));
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_COMMAND_CODE_NOT_SUPPORTED);
}

ZTEST(stsafe_a120_emulator_session, test_host_key_slot_survives_power_cycles)
{
	const uint8_t message[] = {0x42};

	Z_TEST_SKIP_IFNDEF(CONFIG_PM_DEVICE_RUNTIME);

	test_provision(0);
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);

	zassert_ok(pm_device_runtime_put(stsafe_a120_test_device));
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));

	/* The counter is non-volatile: the next command goes on from it. */
	zassert_equal(test_counter(), 1);
	test_send_protected(STSAFE_A120_EMULATOR_COMMAND_ECHO, message, sizeof(message), false,
			    false);
	test_assert_status(STSAFE_A120_EMULATOR_STATUS_OK);
	zassert_true(test_response_mac_is_valid(2));
}

ZTEST(stsafe_a120_emulator_session, test_reset_empties_the_host_key_slot)
{
	struct stsafe_a120_emulator_host_key_slot slot;

	test_provision(9);
	stsafe_a120_emulator_set_host_key_provisioning(stsafe_a120_test_emulator, false, true);
	zassert_ok(stsafe_a120_emulator_set_command_authorization(
		stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_COMMAND_READ, 0,
		STSAFE_A120_EMULATOR_COMMAND_ACCESS_HOST, true, true));

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);

	stsafe_a120_emulator_get_host_key_slot(stsafe_a120_test_emulator, &slot);
	zassert_false(slot.provisioned);
	test_query(STSAFE_A120_EMULATOR_QUERY_HOST_KEY_PROVISIONING);
	zassert_equal(test_response.data[0], BIT(1) | BIT(3));
	test_query(STSAFE_A120_EMULATOR_QUERY_COMMAND_AUTHORIZATION);
	/* Read is the fourth record: access condition free, no encryption. */
	zassert_equal(test_response.data[2U + 3U * 3U], STSAFE_A120_EMULATOR_COMMAND_READ);
	zassert_equal(test_response.data[2U + 3U * 3U + 1U],
		      STSAFE_A120_EMULATOR_COMMAND_ACCESS_FREE);
	zassert_equal(test_response.data[2U + 3U * 3U + 2U], 0);
}

ZTEST(stsafe_a120_emulator_session, test_direct_provisioning_checks_the_key_length)
{
	zassert_equal(stsafe_a120_emulator_provision_host_keys(
			      stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_256,
			      test_host_keys, sizeof(test_host_keys), 0),
		      -EINVAL);
	zassert_equal(stsafe_a120_emulator_provision_host_keys(
			      stsafe_a120_test_emulator, STSAFE_A120_EMULATOR_HOST_KEY_AES_128,
			      test_host_keys, sizeof(test_host_keys) - 1U, 0),
		      -EINVAL);
}

/**
 * @brief Suite setup before each test: new device, powered through the driver.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_session_before(void *fixture)
{
	ARG_UNUSED(fixture);

	stsafe_a120_emulator_reset(stsafe_a120_test_emulator);
	zassert_ok(pm_device_runtime_get(stsafe_a120_test_device));
}

/**
 * @brief Suite teardown after each test: release the power references.
 *
 * @param fixture Unused.
 */
static void stsafe_a120_emulator_session_after(void *fixture)
{
	ARG_UNUSED(fixture);

	while (pm_device_runtime_usage(stsafe_a120_test_device) > 0) {
		(void)pm_device_runtime_put(stsafe_a120_test_device);
	}
}

ZTEST_SUITE(stsafe_a120_emulator_session, NULL, NULL, stsafe_a120_emulator_session_before,
	    stsafe_a120_emulator_session_after, NULL);
