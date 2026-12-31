/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * User data of the integration test of the erase. See user_data.h.
 *
 * The factory default state is the content of both devices before the first user data, not a list
 * of places to look at: data that a service keeps in a place that the test does not know is found.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zephyr/device.h>
#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/input/input.h>
#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/printk.h>
#include <zephyr/sys/util.h>
#include <zephyr/zbus/zbus.h>

#include <psa/crypto.h>

#include <posix_board_if.h>

#include <tessera/crypto_interface.h>
#include <tessera/drivers/provisioning_data.h>
#include <tessera/drivers/provisioning_data_emulated.h>
#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/fault.h>
#include <tessera/nfc.h>
#include <tessera/password.h>
#include <tessera/security_log.h>
#include <tessera/settings_service.h>
#include <tessera/token.h>

#include "fault_internal.h"
#include "security_key_credential.h"
#include "security_key_resident.h"
#include "security_key_store.h"
#include "token_apdu.h"
#include "token_key.h"
#include "token_openpgp.h"
#include "token_store.h"
#include "user_data.h"

/** Longest wait for a request of a service. */
#define TEST_TIMEOUT K_SECONDS(5)

/** Longest wait for a state, in milliseconds, and time between two reads of it. */
#define TEST_STATE_TIMEOUT_MS  5000
#define TEST_STATE_INTERVAL_MS 5

/** Time that BOOT stays pressed, in milliseconds: a short press. */
#define TEST_PRESS_TIME_MS 100

/** Key code of BOOT (native_sim.overlay). */
#define TEST_BOOT_KEY_CODE DT_PROP(DT_NODELABEL(boot_button), zephyr_code)

/** Entry of the trusted public key. */
#define TEST_TRUSTED_KEY_ENTRY 3U

/** Value of the runtime parameter, not its default. */
#define TEST_INACTIVITY_TIMEOUT_S 1234U

/** First and last private key slots of the token: each one has the zone of its number. */
#define TEST_TOKEN_SLOT_FIRST TOKEN_KEY_SLOT_SIGNATURE
#define TEST_TOKEN_SLOT_LAST  TOKEN_KEY_SLOT_AUTHENTICATION

/** Bytes of a key zone compared at a time: less than a public key, more than its header. */
#define TEST_WINDOW_SIZE 20U

BUILD_ASSERT((STSAFE_A120_EMULATOR_DATA_ZONE_SIZE % TEST_WINDOW_SIZE) == 0U,
	     "the windows cover a whole key zone");

/** Bytes of the settings partition read at a time. */
#define TEST_CHUNK_SIZE 256U

/** Data field of GENERATE ASYMMETRIC KEY PAIR: the control reference template of a key. */
#define TEST_SIGNATURE_KEY_TEMPLATE      0xB6U
#define TEST_DECRYPTION_KEY_TEMPLATE     0xB8U
#define TEST_AUTHENTICATION_KEY_TEMPLATE 0xA4U

/** PINs of the token. */
#define TEST_USER_PIN  "123456"
#define TEST_ADMIN_PIN "12345678"

/** Contact of the user. */
static const uint8_t test_vcard[] = "BEGIN:VCARD\r\nVERSION:3.0\r\nN:Doe;Jane;;;\r\nFN:Jane Doe\r\n"
				    "TEL;TYPE=CELL:+34600000000\r\nEND:VCARD\r\n";

/** Password of the user. */
static const uint8_t test_password[] = "correct-horse";

/** Relying party of the credential, and its user. */
static const uint8_t test_relying_party[] = "example.com";
static const uint8_t test_user_name[] = "jane.doe";

/** Certificate of the user: a DER SEQUENCE. */
static const uint8_t test_certificate[] = {0x30, 0x03, 0x02, 0x01, 0x01};

/** Name and value of a BLE bond, as the Bluetooth host would write it. */
#define TEST_BOND_NAME "bt/keys/c0ffee0123450"
static const uint8_t test_bond[] = "BOND-LONG-TERM-KEY-OF-THE-PHONE";

/** I2C password of the tag. */
static const uint8_t test_tag_password[PROVISIONING_DATA_ST25DV_PASSWORD_SIZE] = {
	0x3c, 0x9a, 0x51, 0xe7, 0x08, 0xd4, 0x6b, 0x22,
};

/** Emulator of the NFC tag. */
static const struct emul *const test_tag = EMUL_DT_GET(DT_NODELABEL(st25dv));

/** Emulator of the secure element. */
static const struct emul *const test_secure_element = EMUL_DT_GET(DT_NODELABEL(stsafe));

/** Emulated provisioning data. */
static const struct device *const test_provisioning_data =
	DEVICE_DT_GET(DT_CHOSEN(tessera_provisioning_data));

/** Content of both devices. */
struct test_snapshot {
	/** NFC tag. */
	struct st25dv_emulator_content tag;
	/** Secure element. */
	struct stsafe_a120_emulator_content secure_element;
};

/** Snapshots that the checks compare with, kept across the restarts. */
static struct {
	/** Before the first user data. */
	struct test_snapshot factory;
	/** With the user data. */
	struct test_snapshot user;
} test_snapshots;

BUILD_ASSERT(sizeof(test_snapshots) <= PARTITION_SIZE(test_snapshot_partition),
	     "the snapshots fit in their partition");

/** Content of both devices now. */
static struct st25dv_emulator_content test_current_tag;
static struct stsafe_a120_emulator_content test_current_secure_element;

/** Answer of the token. */
static uint8_t test_answer[TOKEN_ANSWER_SIZE_MAX];

void test_require(const char *message, bool passed)
{
	if (!passed) {
		printk("Test failed: %s\n", message);
		posix_exit(1);
	}
}

void user_data_press_boot(void)
{
	(void)input_report_key(NULL, TEST_BOOT_KEY_CODE, 1, true, K_FOREVER);
	k_msleep(TEST_PRESS_TIME_MS);
	(void)input_report_key(NULL, TEST_BOOT_KEY_CODE, 0, true, K_FOREVER);
}

/**
 * @brief Read the content of both devices.
 *
 * @param[out] tag Content of the NFC tag.
 * @param[out] secure_element Content of the secure element.
 */
static void test_read_devices(struct st25dv_emulator_content *tag,
			      struct stsafe_a120_emulator_content *secure_element)
{
	st25dv_emulator_get_content(test_tag, tag);
	test_require("content of the secure element",
		     stsafe_a120_emulator_get_content(test_secure_element, secure_element) == 0);
}

void user_data_provision(void)
{
	test_require("password of the tag in the provisioning data",
		     provisioning_data_emulated_write(
			     test_provisioning_data, PROVISIONING_DATA_ITEM_ST25DV_PASSWORD,
			     test_tag_password, sizeof(test_tag_password)) == 0);
	st25dv_emulator_set_password(test_tag, test_tag_password);
	test_require("configuration of the tag", nfc_configure_tag(TEST_TIMEOUT) == 0);
	test_require("tag without a vCard", nfc_write_vcard(NULL, 0U, TEST_TIMEOUT) == 0);

	test_read_devices(&test_snapshots.factory.tag, &test_snapshots.factory.secure_element);
}

/**
 * @brief Write the passwords of every slot.
 */
static void test_write_passwords(void)
{
	const struct password_slot_settings settings = {
		.layout = PASSWORD_LAYOUT_DEFAULT,
		.omitted_count = 1U,
	};

	for (uint8_t slot = 0U; slot < PASSWORD_SLOT_COUNT; slot++) {
		test_require("password",
			     password_write(slot, test_password, sizeof(test_password) - 1U,
					    settings, NULL, TEST_TIMEOUT) == 0);
	}
}

/**
 * @brief Write a discoverable credential and a PIN of the security key, as its CTAP layer does.
 */
static void test_write_security_key(void)
{
	static struct security_key_credential_relying_party relying_party;
	static struct security_key_resident resident;
	uint8_t public_key[SECURITY_KEY_CTAP_PUBLIC_KEY_SIZE];
	struct security_key_store_state state = {.pin_set = true};

	test_require("relying party", security_key_credential_open(test_relying_party,
								   sizeof(test_relying_party) - 1U,
								   &relying_party) == 0);
	test_require("credential",
		     security_key_credential_create(&relying_party,
						    SECURITY_KEY_CREDENTIAL_FLAG_DISCOVERABLE,
						    resident.id, public_key) == 0);
	(void)memcpy(resident.relying_party_id_hash, relying_party.id_hash,
		     sizeof(resident.relying_party_id_hash));
	resident.user_id[0] = 1U;
	resident.user_id_size = 1U;
	(void)memcpy(resident.relying_party_id, test_relying_party,
		     sizeof(test_relying_party) - 1U);
	resident.relying_party_id_size = sizeof(test_relying_party) - 1U;
	(void)memcpy(resident.user_name, test_user_name, sizeof(test_user_name) - 1U);
	resident.user_name_size = sizeof(test_user_name) - 1U;
	security_key_credential_close(&relying_party);

	(void)memset(state.pin_hash, 0x5a, sizeof(state.pin_hash));
	test_require("state of the security key", security_key_store_write(&state) == 0);
	test_require("discoverable credential", security_key_resident_save(&resident) == 0);
}

/**
 * @brief Run an operation on the token, which must succeed.
 *
 * @param operation Operation.
 * @param command Command APDU, or NULL.
 * @param length Length of the command.
 */
static void test_token_run(enum token_operation operation, const uint8_t *command, size_t length)
{
	size_t answer_length = 0U;
	int result = token_submit(TOKEN_TRANSPORT_USB, operation, command, length);

	test_require("operation of the token", result == 0);
	for (int elapsed = 0; elapsed < TEST_STATE_TIMEOUT_MS; elapsed += TEST_STATE_INTERVAL_MS) {
		k_msleep(TEST_STATE_INTERVAL_MS);
		result = token_take_answer(TOKEN_TRANSPORT_USB, test_answer, sizeof(test_answer),
					   &answer_length);
		if (result == 0) {
			break;
		}
	}

	test_require("answer of the token", result == 0);
	test_require(
		"status word of the token",
		(operation != TOKEN_OPERATION_COMMAND) ||
			((answer_length >= TOKEN_APDU_STATUS_WORD_SIZE) &&
			 (sys_get_be16(&test_answer[answer_length - TOKEN_APDU_STATUS_WORD_SIZE]) ==
			  TOKEN_APDU_STATUS_SUCCESS)));
}

/**
 * @brief Generate a key of the token.
 *
 * @param key_template Control reference template of the key.
 */
static void test_token_generate(uint8_t key_template)
{
	const uint8_t command[] = {0x00,
				   TOKEN_OPENPGP_INSTRUCTION_GENERATE,
				   TOKEN_OPENPGP_GENERATE_NEW,
				   0x00,
				   0x02,
				   key_template,
				   0x00,
				   0x00};

	test_token_run(TOKEN_OPERATION_COMMAND, command, sizeof(command));
}

/**
 * @brief Set the PINs of the token, which the user confirms, then write its keys, the name of the
 * cardholder and a certificate.
 */
static void test_write_token(void)
{
	static const uint8_t select[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_SELECT,
					 0x04, 0x00,
					 0x06, 0xD2,
					 0x76, 0x00,
					 0x01, 0x24,
					 0x01};
	static const uint8_t verify[] = {0x00,
					 TOKEN_OPENPGP_INSTRUCTION_VERIFY,
					 TOKEN_OPENPGP_VERIFY_PRESENT,
					 TOKEN_OPENPGP_REFERENCE_ADMIN_PIN,
					 0x08,
					 '1',
					 '2',
					 '3',
					 '4',
					 '5',
					 '6',
					 '7',
					 '8'};
	static const uint8_t put_name[] = {0x00, TOKEN_OPENPGP_INSTRUCTION_PUT_DATA,
					   0x00, 0x5B,
					   0x08, 'D',
					   'o',  'e',
					   '<',  'J',
					   'a',  'n',
					   'e'};
	const struct token_setup_pins pins = {
		.user_pin = (const uint8_t *)TEST_USER_PIN,
		.user_pin_length = sizeof(TEST_USER_PIN) - 1U,
		.admin_pin = (const uint8_t *)TEST_ADMIN_PIN,
		.admin_pin_length = sizeof(TEST_ADMIN_PIN) - 1U,
	};
	struct token_setup_state state = {0};

	test_require("setup of the token", token_request_setup(&pins, NULL, TEST_TIMEOUT) == 0);
	k_msleep(TEST_PRESS_TIME_MS);
	user_data_press_boot();
	for (int elapsed = 0; elapsed < TEST_STATE_TIMEOUT_MS; elapsed += TEST_STATE_INTERVAL_MS) {
		k_msleep(TEST_STATE_INTERVAL_MS);
		test_require("state of the token", token_read_setup(&state, TEST_TIMEOUT) == 0);
		if (state.status == TOKEN_SETUP_STATUS_DONE) {
			break;
		}
	}
	test_require("PINs of the token", state.status == TOKEN_SETUP_STATUS_DONE);

	test_token_run(TOKEN_OPERATION_POWER_ON, NULL, 0U);
	test_token_run(TOKEN_OPERATION_COMMAND, select, sizeof(select));
	test_token_run(TOKEN_OPERATION_COMMAND, verify, sizeof(verify));
	test_token_generate(TEST_SIGNATURE_KEY_TEMPLATE);
	test_token_generate(TEST_DECRYPTION_KEY_TEMPLATE);
	test_token_generate(TEST_AUTHENTICATION_KEY_TEMPLATE);
	test_token_run(TOKEN_OPERATION_COMMAND, put_name, sizeof(put_name));
	test_token_run(TOKEN_OPERATION_POWER_OFF, NULL, 0U);
	test_require(
		"certificate of the token",
		token_store_write_certificate(0U, test_certificate, sizeof(test_certificate)) == 0);
}

/**
 * @brief Import a certificate for the signature key of the token, and trust its public key.
 */
static void test_write_key_records(void)
{
	const psa_key_id_t signature_key =
		TESSERA_CRYPTO_KEY_ID_PRIVATE_SLOT(TOKEN_KEY_SLOT_SIGNATURE);
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t public_key[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
	psa_key_id_t trusted_key = PSA_KEY_ID_NULL;
	size_t length = 0U;

	test_require("certificate",
		     tessera_crypto_import_certificate(signature_key, test_certificate,
						       sizeof(test_certificate)) == PSA_SUCCESS);
	test_require("public key",
		     tessera_crypto_export_public_key(signature_key, public_key, sizeof(public_key),
						      &length) == PSA_SUCCESS);

	psa_set_key_id(&attributes, TESSERA_CRYPTO_KEY_ID_TRUSTED_KEY(TEST_TRUSTED_KEY_ENTRY));
	psa_set_key_lifetime(&attributes, TESSERA_CRYPTO_KEY_LIFETIME_STSAFE_A120);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
	test_require("trusted public key",
		     tessera_crypto_import_key(&attributes, public_key, length, &trusted_key) ==
			     PSA_SUCCESS);
}

/**
 * @brief Write a runtime parameter and a BLE bond in the settings partition, and a fault report.
 */
static void test_write_platform(void)
{
	const struct fault_report report = {
		.kind = FAULT_KIND_JOB_TOO_LONG,
		.module_order = FAULT_MODULE_UNATTRIBUTABLE,
	};
	struct fault_status status;

	test_require("runtime parameter",
		     settings_service_parameter_set(SETTINGS_SERVICE_PARAMETER_INACTIVITY_TIMEOUT,
						    TEST_INACTIVITY_TIMEOUT_S, TEST_TIMEOUT) == 0);
	test_require("write of the parameter", settings_service_flush(TEST_TIMEOUT) == 0);
	test_require("BLE bond",
		     settings_save_one(TEST_BOND_NAME, test_bond, sizeof(test_bond)) == 0);

	fault_service_store_report(&report);
	fault_status_get(&status);
	test_require("fault report", status.report_valid);
}

/**
 * @brief Tell whether the settings partition holds the value of the BLE bond.
 *
 * @retval true  It does.
 * @retval false It does not.
 */
static bool test_bond_is_stored(void)
{
	static uint8_t chunk[TEST_CHUNK_SIZE + sizeof(test_bond)];
	const struct flash_area *area;
	bool found = false;

	test_require("settings partition",
		     flash_area_open(PARTITION_ID(storage_partition), &area) == 0);
	for (size_t offset = 0U; !found && (offset < area->fa_size); offset += TEST_CHUNK_SIZE) {
		const size_t length = MIN(sizeof(chunk), area->fa_size - offset);

		test_require("read of the settings partition",
			     flash_area_read(area, (off_t)offset, chunk, length) == 0);
		for (size_t index = 0U; (index + sizeof(test_bond)) <= length; index++) {
			if (memcmp(&chunk[index], test_bond, sizeof(test_bond)) == 0) {
				found = true;
				break;
			}
		}
	}
	flash_area_close(area);

	return found;
}

void user_data_write(void)
{
	test_require("vCard",
		     nfc_write_vcard(test_vcard, sizeof(test_vcard) - 1U, TEST_TIMEOUT) == 0);
	test_write_passwords();
	test_write_security_key();
	test_write_token();
	test_write_key_records();
	test_write_platform();

	test_read_devices(&test_snapshots.user.tag, &test_snapshots.user.secure_element);
	test_require("BLE bond in the settings partition", test_bond_is_stored());
}

/**
 * @brief Check that a private key slot no longer holds the key of the user.
 *
 * The secure element cannot empty a slot: another key pair, which nobody uses, takes the place of
 * the one of the user.
 *
 * @param index Index of the slot in the content.
 */
static void test_check_private_key(size_t index)
{
	const struct stsafe_a120_emulator_private_key_content *user =
		&test_snapshots.user.secure_element.private_keys[index];
	const struct stsafe_a120_emulator_private_key_content *current =
		&test_current_secure_element.private_keys[index];

	if (!user->slot.present) {
		test_require("empty private key slot", !current->slot.present);
		return;
	}

	test_require("private key of the user replaced",
		     memcmp(current->private_key, user->private_key, sizeof(user->private_key)) !=
			     0);
}

/**
 * @brief Tell whether some bytes are not 0.
 *
 * @param bytes Bytes.
 * @param size Number of bytes.
 *
 * @retval true  Some byte is not 0.
 * @retval false Every byte is 0.
 */
static bool test_has_content(const uint8_t *bytes, size_t size)
{
	for (size_t index = 0U; index < size; index++) {
		if (bytes[index] != 0U) {
			return true;
		}
	}

	return false;
}

/**
 * @brief Check the zone of a private key slot of the token: no record, and nothing of the user.
 *
 * The key pair that replaces the one of the user leaves its public key in the zone, in a record
 * whose first byte is 0: the zone is not as in the factory default state, byte for byte.
 *
 * @param slot Slot.
 */
static void test_check_token_key_zone(uint8_t slot)
{
	const size_t start = STSAFE_A120_EMULATOR_CERTIFICATE_ZONE_SIZE +
			     ((size_t)(slot - STSAFE_A120_EMULATOR_DATA_ZONE) *
			      STSAFE_A120_EMULATOR_DATA_ZONE_SIZE);
	const uint8_t *user = &test_snapshots.user.secure_element.zones[start];
	const uint8_t *current = &test_current_secure_element.zones[start];

	test_require("key of the user in its zone before the erase", user[0] != 0U);
	test_require("no key record in the zone", current[0] == 0U);
	for (size_t offset = 0U; offset < STSAFE_A120_EMULATOR_DATA_ZONE_SIZE;
	     offset += TEST_WINDOW_SIZE) {
		test_require(
			"nothing of the user in the key zone",
			!test_has_content(&user[offset], TEST_WINDOW_SIZE) ||
				(memcmp(&user[offset], &current[offset], TEST_WINDOW_SIZE) != 0));
	}

	/* Checked: the comparison of every zone skips it. */
	(void)memcpy(&test_current_secure_element.zones[start],
		     &test_snapshots.factory.secure_element.zones[start],
		     STSAFE_A120_EMULATOR_DATA_ZONE_SIZE);
}

/**
 * @brief Check the secure element: every zone, access condition and symmetric key slot as in the
 * factory default state, the device key and the host keys kept, and no private key of the user.
 */
static void test_check_secure_element(void)
{
	const struct stsafe_a120_emulator_content *factory = &test_snapshots.factory.secure_element;
	const struct stsafe_a120_emulator_content *current = &test_current_secure_element;

	for (uint8_t slot = TEST_TOKEN_SLOT_FIRST; slot <= TEST_TOKEN_SLOT_LAST; slot++) {
		test_check_token_key_zone(slot);
	}
	for (size_t offset = 0U; offset < sizeof(factory->zones); offset++) {
		if (current->zones[offset] != factory->zones[offset]) {
			printk("Byte %zu of the zones: 0x%02x, 0x%02x in the factory state\n",
			       offset, current->zones[offset], factory->zones[offset]);
			test_require("zones of the secure element", false);
		}
	}
	for (size_t zone = 0U; zone < ARRAY_SIZE(factory->zone_access); zone++) {
		test_require("access conditions of the zones",
			     (current->zone_access[zone].read == factory->zone_access[zone].read) &&
				     (current->zone_access[zone].update ==
				      factory->zone_access[zone].update));
	}
	for (size_t slot = 0U; slot < ARRAY_SIZE(factory->symmetric_keys); slot++) {
		test_require("symmetric key slots of the secure element",
			     current->symmetric_keys[slot].present ==
				     factory->symmetric_keys[slot].present);
	}

	test_require("host keys kept",
		     current->host_key_slot.provisioned &&
			     (memcmp(current->host_key_slot.keys, factory->host_key_slot.keys,
				     sizeof(factory->host_key_slot.keys)) == 0));
	test_require("device key kept",
		     memcmp(current->private_keys[STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT].private_key,
			    factory->private_keys[STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT].private_key,
			    sizeof(factory->private_keys[0].private_key)) == 0);
	for (size_t index = STSAFE_A120_EMULATOR_DEVICE_KEY_SLOT + 1U;
	     index < ARRAY_SIZE(factory->private_keys); index++) {
		test_check_private_key(index);
	}
}

void user_data_save_snapshots(void)
{
	const struct flash_area *area;

	test_require("partition of the snapshots",
		     flash_area_open(PARTITION_ID(test_snapshot_partition), &area) == 0);
	test_require("erase of the snapshots", flash_area_erase(area, 0, area->fa_size) == 0);
	test_require("write of the snapshots",
		     flash_area_write(area, 0, &test_snapshots, sizeof(test_snapshots)) == 0);
	flash_area_close(area);
}

void user_data_load_snapshots(void)
{
	const struct flash_area *area;

	test_require("partition of the snapshots",
		     flash_area_open(PARTITION_ID(test_snapshot_partition), &area) == 0);
	test_require("read of the snapshots",
		     flash_area_read(area, 0, &test_snapshots, sizeof(test_snapshots)) == 0);
	flash_area_close(area);
}

void user_data_check_erased(bool tag_erased)
{
	const struct st25dv_emulator_content *tag =
		tag_erased ? &test_snapshots.factory.tag : &test_snapshots.user.tag;
	struct fault_status status;

	test_read_devices(&test_current_tag, &test_current_secure_element);

	test_require("memory of the tag", memcmp(test_current_tag.user_memory, tag->user_memory,
						 sizeof(tag->user_memory)) == 0);
	test_require("configuration of the tag kept",
		     (memcmp(test_current_tag.static_registers, tag->static_registers,
			     sizeof(tag->static_registers)) == 0) &&
			     (memcmp(test_current_tag.password, tag->password,
				     sizeof(tag->password)) == 0));
	test_check_secure_element();

	test_require("BLE bond erased", !test_bond_is_stored());
	fault_status_get(&status);
	test_require("fault report erased", !status.report_valid);
}

void user_data_check_kept(void)
{
	const struct stsafe_a120_emulator_content *user = &test_snapshots.user.secure_element;
	const struct stsafe_a120_emulator_content *current = &test_current_secure_element;

	test_read_devices(&test_current_tag, &test_current_secure_element);

	test_require("vCard kept",
		     memcmp(test_current_tag.user_memory, test_snapshots.user.tag.user_memory,
			    sizeof(test_current_tag.user_memory)) == 0);
	test_require("zones of the secure element kept",
		     memcmp(current->zones, user->zones, sizeof(user->zones)) == 0);
	ARRAY_FOR_EACH(user->private_keys, index) {
		test_require("private keys kept",
			     (current->private_keys[index].slot.present ==
			      user->private_keys[index].slot.present) &&
				     (memcmp(current->private_keys[index].private_key,
					     user->private_keys[index].private_key,
					     sizeof(user->private_keys[index].private_key)) == 0));
	}
	ARRAY_FOR_EACH(user->symmetric_keys, slot) {
		test_require("symmetric keys kept", current->symmetric_keys[slot].present ==
							    user->symmetric_keys[slot].present);
	}
	test_require("BLE bond kept", test_bond_is_stored());
}

void user_data_set_tag_silent(bool silent)
{
	st25dv_emulator_refuse_next_transfers(test_tag, silent ? UINT_MAX : 0U);
}

void user_data_check_log(uint8_t failed_parts, bool numbers_go_on)
{
	static struct security_log_page page;

	test_require("security event log", security_log_read(1U, &page, TEST_TIMEOUT) == 0);
	test_require("only the erase in the log",
		     (page.count == 1U) &&
			     (page.events[0].type == SECURITY_LOG_EVENT_USER_DATA_ERASED) &&
			     (page.events[0].detail == failed_parts));
	test_require("the numbers of the log go on",
		     !numbers_go_on || (page.events[0].sequence > 1U));
}

void user_data_check_factory_state(void)
{
	struct password_slot_status passwords[PASSWORD_SLOT_COUNT];
	struct security_key_store_state security_key;
	struct token_setup_state token;
	uint8_t vcard[NFC_VCARD_SIZE_MAX];
	size_t length = 0U;

	test_require("no vCard", (nfc_read_vcard(vcard, sizeof(vcard), &length, TEST_TIMEOUT) ==
				  0) && (length == 0U));

	test_require("password slots", password_list(passwords, TEST_TIMEOUT) == 0);
	ARRAY_FOR_EACH(passwords, slot) {
		test_require("no password", !passwords[slot].stored);
	}

	test_require("security key without a PIN",
		     (security_key_store_read(&security_key) == 0) && !security_key.pin_set);

	test_require("token in its factory state",
		     (token_read_setup(&token, TEST_TIMEOUT) == 0) && token.factory);

	for (int parameter = 0; parameter < SETTINGS_SERVICE_PARAMETER_COUNT; parameter++) {
		test_require("default parameters",
			     !settings_service_parameter_is_stored(
				     (enum settings_service_parameter)parameter));
	}
}
