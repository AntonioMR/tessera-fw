/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Unit tests of the version command of the management interface (group 105), on the version module
 * itself: the straps are on the fake GPIO controller and the slots of the bootloader come from the
 * fake bootloader slots driver. Shared support in management_test.h.
 */

#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_decode.h>

#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/sys/util.h>
#include <zephyr/ztest.h>

#include <mgmt/mcumgr/util/zcbor_bulk.h>

#include <tessera/application.h>
#include <tessera/drivers/bootloader_slots.h>
#include <tessera/test/fake_bootloader_slots.h>
#include <tessera/test/fake_gpio.h>
#include <tessera/version.h>

#include "management_test.h"
#include "usb_transport_management.h"

/** Strap HW_VER_0 on the fake GPIO controller, as on the board. */
#define USB_TRANSPORT_TEST_HW_VER_0_PIN 29

/** Firmware versions of the MCUboot of S0 and S1 of the tests. */
#define USB_TRANSPORT_TEST_S0_VERSION 1U
#define USB_TRANSPORT_TEST_S1_VERSION 2U

/** Commit of the MCUboot of the tests. */
#define USB_TRANSPORT_TEST_BOOTLOADER_COMMIT 0x8886381eU

/** A wrong magic of a version information. */
#define USB_TRANSPORT_TEST_WRONG_MAGIC 0x12345678U

/** Slot of the response when no slot runs a bootloader. */
#define USB_TRANSPORT_TEST_NO_SLOT 255U

/** Length of the texts that the decoder keeps, terminator included. */
#define USB_TRANSPORT_TEST_TEXT_SIZE 32

/** An image map, as decoded by the tests. */
struct usb_transport_test_image {
	/** The map is in the response. */
	bool present;
	/** "image". */
	uint32_t image;
	/** "version", terminated. */
	char version[USB_TRANSPORT_TEST_TEXT_SIZE];
	/** "counter". */
	uint32_t counter;
	/** "date". */
	uint32_t date;
	/** "commit". */
	uint32_t commit;
	/** "branch", terminated. */
	char branch[USB_TRANSPORT_TEST_TEXT_SIZE];
	/** "flags". */
	uint32_t flags;
	/** "keys". */
	uint32_t keys;
	/** "hardware". */
	uint32_t hardware;
};

/** Response of the version command, as decoded by the tests. */
struct usb_transport_test_version_response {
	/** "application". */
	struct usb_transport_test_image application;
	/** The response has a "hardware". */
	bool has_hardware;
	/** "hardware". */
	uint32_t hardware;
	/** The response has a "bootloader". */
	bool has_bootloader;
	/** "slot" of the bootloader. */
	uint32_t slot;
	/** "valid" of the bootloader. */
	bool valid[VERSION_BOOTLOADER_SLOT_COUNT];
	/** Number of entries of "valid". */
	size_t valid_count;
	/** "versions" of the bootloader. */
	uint32_t versions[VERSION_BOOTLOADER_SLOT_COUNT];
	/** Number of entries of "versions". */
	size_t version_count;
	/** "image" of the bootloader. */
	struct usb_transport_test_image bootloader_image;
};

/** Response of the last version command. */
static struct usb_transport_test_version_response usb_transport_test_version;

/** State of the slots that the fake driver reports. */
static struct bootloader_slots_state usb_transport_test_slots;

/** Version information in the code of the bootloader that the fake driver reports. */
static struct version_info usb_transport_test_bootloader_code;

/**
 * @brief Copy a decoded text, terminated.
 *
 * @param[out] copy Copy, USB_TRANSPORT_TEST_TEXT_SIZE bytes.
 * @param      text Decoded text.
 */
static void usb_transport_test_copy_text(char *copy, const struct zcbor_string *text)
{
	zassert_true(text->len < USB_TRANSPORT_TEST_TEXT_SIZE, "text too long");
	memcpy(copy, text->value, text->len);
	copy[text->len] = '\0';
}

/**
 * @brief Decode an image map. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the map.
 * @param result struct usb_transport_test_image.
 *
 * @retval true  Decoded, with every member.
 * @retval false Not an image map.
 */
static bool usb_transport_test_decode_image(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_image *image = result;
	struct zcbor_string version = {0};
	struct zcbor_string branch = {0};
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("image", zcbor_uint32_decode, &image->image),
		ZCBOR_MAP_DECODE_KEY_DECODER("version", zcbor_tstr_decode, &version),
		ZCBOR_MAP_DECODE_KEY_DECODER("counter", zcbor_uint32_decode, &image->counter),
		ZCBOR_MAP_DECODE_KEY_DECODER("date", zcbor_uint32_decode, &image->date),
		ZCBOR_MAP_DECODE_KEY_DECODER("commit", zcbor_uint32_decode, &image->commit),
		ZCBOR_MAP_DECODE_KEY_DECODER("branch", zcbor_tstr_decode, &branch),
		ZCBOR_MAP_DECODE_KEY_DECODER("flags", zcbor_uint32_decode, &image->flags),
		ZCBOR_MAP_DECODE_KEY_DECODER("keys", zcbor_uint32_decode, &image->keys),
		ZCBOR_MAP_DECODE_KEY_DECODER("hardware", zcbor_uint32_decode, &image->hardware),
	};

	if ((zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) ||
	    (decoded != ARRAY_SIZE(map))) {
		return false;
	}
	usb_transport_test_copy_text(image->version, &version);
	usb_transport_test_copy_text(image->branch, &branch);
	image->present = true;

	return true;
}

/**
 * @brief Decode the "valid" list of the bootloader. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the list.
 * @param result struct usb_transport_test_version_response.
 *
 * @retval true  Decoded.
 * @retval false Not a list of booleans.
 */
static bool usb_transport_test_decode_valid(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_version_response *response = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		bool valid;

		if (!zcbor_bool_decode(state, &valid)) {
			return false;
		}
		if (response->valid_count < ARRAY_SIZE(response->valid)) {
			response->valid[response->valid_count] = valid;
		}
		response->valid_count++;
	}

	return zcbor_list_end_decode(state);
}

/**
 * @brief Decode the "versions" list of the bootloader. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the list.
 * @param result struct usb_transport_test_version_response.
 *
 * @retval true  Decoded.
 * @retval false Not a list of unsigned integers.
 */
static bool usb_transport_test_decode_versions(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_version_response *response = result;

	if (!zcbor_list_start_decode(state)) {
		return false;
	}
	while (!zcbor_array_at_end(state)) {
		uint32_t version;

		if (!zcbor_uint32_decode(state, &version)) {
			return false;
		}
		if (response->version_count < ARRAY_SIZE(response->versions)) {
			response->versions[response->version_count] = version;
		}
		response->version_count++;
	}

	return zcbor_list_end_decode(state);
}

/**
 * @brief Decode the "bootloader" map. zcbor decoder for zcbor_map_decode_bulk().
 *
 * @param state  Decoder state, at the map.
 * @param result struct usb_transport_test_version_response.
 *
 * @retval true  Decoded, with a slot.
 * @retval false Not a bootloader map.
 */
static bool usb_transport_test_decode_bootloader(zcbor_state_t *state, void *result)
{
	struct usb_transport_test_version_response *response = result;
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("slot", zcbor_uint32_decode, &response->slot),
		ZCBOR_MAP_DECODE_KEY_DECODER("valid", usb_transport_test_decode_valid, response),
		ZCBOR_MAP_DECODE_KEY_DECODER("versions", usb_transport_test_decode_versions,
					     response),
		ZCBOR_MAP_DECODE_KEY_DECODER("image", usb_transport_test_decode_image,
					     &response->bootloader_image),
	};

	if (zcbor_map_decode_bulk(state, map, ARRAY_SIZE(map), &decoded) != 0) {
		return false;
	}

	return zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "slot");
}

/** @brief Send a read of the version command, expect success, and decode its response. */
static void usb_transport_test_version_read(void)
{
	struct usb_transport_test_version_response *response = &usb_transport_test_version;
	zcbor_state_t states[6];
	size_t decoded = 0U;
	struct zcbor_map_decode_key_val map[] = {
		ZCBOR_MAP_DECODE_KEY_DECODER("application", usb_transport_test_decode_image,
					     &response->application),
		ZCBOR_MAP_DECODE_KEY_DECODER("hardware", zcbor_uint32_decode, &response->hardware),
		ZCBOR_MAP_DECODE_KEY_DECODER("bootloader", usb_transport_test_decode_bootloader,
					     response),
	};

	memset(response, 0, sizeof(*response));
	usb_transport_test_command_empty(MGMT_OP_READ, USB_TRANSPORT_MANAGEMENT_GROUP_VERSION,
					 USB_TRANSPORT_MANAGEMENT_VERSION_COMMAND_VERSION);
	usb_transport_test_expect_success();

	zcbor_new_decode_state(states, ARRAY_SIZE(states), usb_transport_test_response.payload,
			       usb_transport_test_response.payload_length, 1, NULL, 0);
	zassert_ok(zcbor_map_decode_bulk(states, map, ARRAY_SIZE(map), &decoded),
		   "response not a version map");
	response->has_hardware = zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "hardware");
	response->has_bootloader =
		zcbor_map_decode_bulk_key_found(map, ARRAY_SIZE(map), "bootloader");
}

/**
 * @brief Read of the fake bootloader slots driver: report usb_transport_test_slots.
 *
 * @param dev Bootloader slots device.
 * @param[out] state State of the slots.
 *
 * @retval 0 Always.
 */
static int usb_transport_test_report_slots(const struct device *dev,
					   struct bootloader_slots_state *state)
{
	ARG_UNUSED(dev);

	*state = usb_transport_test_slots;

	return 0;
}

/**
 * @brief Code read of the fake bootloader slots driver: usb_transport_test_bootloader_code.
 *
 * @param dev Bootloader slots device.
 * @param slot Slot.
 * @param offset Offset from the start of the code.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @retval 0 Always.
 */
static int usb_transport_test_report_code(const struct device *dev, int slot, uint32_t offset,
					  void *buffer, size_t size)
{
	ARG_UNUSED(dev);
	ARG_UNUSED(slot);
	ARG_UNUSED(offset);

	memcpy(buffer, &usb_transport_test_bootloader_code,
	       MIN(size, sizeof(usb_transport_test_bootloader_code)));

	return 0;
}

/**
 * @brief Report MCUboot in S0 and S1, valid, the slot that runs, and the version information of
 * the MCUboot of S1 in its code.
 *
 * @param active Slot that runs.
 */
static void usb_transport_test_report_bootloader(int active)
{
	usb_transport_test_slots = (struct bootloader_slots_state){
		.slots = {{.present = true,
			   .valid = true,
			   .firmware_version = USB_TRANSPORT_TEST_S0_VERSION},
			  {.present = true,
			   .valid = true,
			   .firmware_version = USB_TRANSPORT_TEST_S1_VERSION}},
		.active = active,
	};
	usb_transport_test_bootloader_code = (struct version_info){
		.magic = VERSION_INFO_MAGIC,
		.layout = VERSION_INFO_LAYOUT,
		.image = VERSION_IMAGE_MCUBOOT_S1,
		.version = 0U,
		.subversion = 1U,
		.revision = 1U,
		.counter = USB_TRANSPORT_TEST_S1_VERSION,
		.commit = USB_TRANSPORT_TEST_BOOTLOADER_COMMIT,
		.signing_keys = VERSION_SIGNING_KEYS_DEVELOPMENT,
		.branch = "master",
	};
	fake_bootloader_slots_read_fake.custom_fake = usb_transport_test_report_slots;
	fake_bootloader_slots_read_code_fake.custom_fake = usb_transport_test_report_code;
}

ZTEST_SUITE(usb_transport_management_version, NULL, usb_transport_test_setup,
	    usb_transport_test_before, NULL, NULL);

/** @verifies MU-04 */
ZTEST(usb_transport_management_version, test_version_gives_the_application)
{
	const struct version_info *info = version_firmware();
	const struct usb_transport_test_image *application =
		&usb_transport_test_version.application;
	char version[VERSION_TEXT_SIZE];

	usb_transport_test_version_read();

	(void)version_format(info, version, sizeof(version));
	zassert_true(application->present);
	zassert_equal(application->image, VERSION_IMAGE_APPLICATION);
	zassert_str_equal(application->version, version);
	zassert_equal(application->counter, info->counter);
	zassert_equal(application->date, info->commit_date);
	zassert_equal(application->commit, info->commit);
	zassert_str_equal(application->branch, info->branch);
	zassert_equal(application->flags, info->flags);
	zassert_equal(application->keys, info->signing_keys);
	zassert_equal(application->hardware, info->hardware_revision);
}

/** @verifies MU-04 */
ZTEST(usb_transport_management_version, test_version_gives_the_hardware_revision_once_read)
{
	const struct device *const straps = DEVICE_DT_GET(DT_NODELABEL(fake_gpio));
	uint8_t revision;

	fake_gpio_set_input(straps, BIT(USB_TRANSPORT_TEST_HW_VER_0_PIN));
	zassert_ok(version_hardware_revision_read(&revision));

	usb_transport_test_version_read();

	zassert_true(usb_transport_test_version.has_hardware);
	zassert_equal(usb_transport_test_version.hardware, 1U);
}

/** @verifies MU-04 */
ZTEST(usb_transport_management_version, test_version_gives_the_bootloader_that_runs)
{
	const struct usb_transport_test_image *image = &usb_transport_test_version.bootloader_image;

	usb_transport_test_report_bootloader(BOOTLOADER_SLOTS_S1);

	usb_transport_test_version_read();

	zassert_true(usb_transport_test_version.has_bootloader);
	zassert_equal(usb_transport_test_version.slot, 1U);
	zassert_equal(usb_transport_test_version.valid_count, VERSION_BOOTLOADER_SLOT_COUNT);
	zassert_true(usb_transport_test_version.valid[0] && usb_transport_test_version.valid[1]);
	zassert_equal(usb_transport_test_version.version_count, VERSION_BOOTLOADER_SLOT_COUNT);
	zassert_equal(usb_transport_test_version.versions[0], USB_TRANSPORT_TEST_S0_VERSION);
	zassert_equal(usb_transport_test_version.versions[1], USB_TRANSPORT_TEST_S1_VERSION);
	zassert_true(image->present);
	zassert_equal(image->image, VERSION_IMAGE_MCUBOOT_S1);
	zassert_str_equal(image->version, "0.1.1");
	zassert_equal(image->counter, USB_TRANSPORT_TEST_S1_VERSION);
	zassert_equal(image->commit, USB_TRANSPORT_TEST_BOOTLOADER_COMMIT);
	zassert_str_equal(image->branch, "master");
	zassert_equal(image->keys, VERSION_SIGNING_KEYS_DEVELOPMENT);
}

ZTEST(usb_transport_management_version, test_bootloader_without_version_information_has_no_image)
{
	usb_transport_test_report_bootloader(BOOTLOADER_SLOTS_S1);
	usb_transport_test_bootloader_code.magic = USB_TRANSPORT_TEST_WRONG_MAGIC;

	usb_transport_test_version_read();

	zassert_true(usb_transport_test_version.has_bootloader);
	zassert_equal(usb_transport_test_version.slot, 1U);
	zassert_false(usb_transport_test_version.bootloader_image.present);
}

ZTEST(usb_transport_management_version, test_no_valid_bootloader_gives_no_slot)
{
	usb_transport_test_report_bootloader(BOOTLOADER_SLOTS_NONE);
	usb_transport_test_slots.slots[0].valid = false;
	usb_transport_test_slots.slots[1].valid = false;

	usb_transport_test_version_read();

	zassert_true(usb_transport_test_version.has_bootloader);
	zassert_equal(usb_transport_test_version.slot, USB_TRANSPORT_TEST_NO_SLOT);
	zassert_false(usb_transport_test_version.valid[0] || usb_transport_test_version.valid[1]);
	zassert_false(usb_transport_test_version.bootloader_image.present);
}

ZTEST(usb_transport_management_version, test_bootloader_that_cannot_be_read_is_left_out)
{
	fake_bootloader_slots_read_fake.return_val = -EIO;

	usb_transport_test_version_read();

	zassert_true(usb_transport_test_version.application.present);
	zassert_false(usb_transport_test_version.has_bootloader);
}

/** @verifies MU-04, FW-23 */
ZTEST(usb_transport_management_version, test_version_is_allowed_in_every_state)
{
	static const enum application_lifecycle_state states[] = {
		APPLICATION_LIFECYCLE_STATE_INIT,
		APPLICATION_LIFECYCLE_STATE_RUN,
		APPLICATION_LIFECYCLE_STATE_ERROR,
		APPLICATION_LIFECYCLE_STATE_REVERT,
		APPLICATION_LIFECYCLE_STATE_REBOOT,
		APPLICATION_LIFECYCLE_STATE_ENTER_BOOTLOADER,
		APPLICATION_LIFECYCLE_STATE_SYSTEM_OFF,
	};

	for (size_t index = 0; index < ARRAY_SIZE(states); index++) {
		usb_transport_test_set_state(states[index]);

		usb_transport_test_version_read();

		zassert_true(usb_transport_test_version.application.present, "state %d",
			     states[index]);
	}
}
