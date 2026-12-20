/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup usb_transport
 * @brief USB transport: version command group of the management interface.
 *
 * The version command reads the version information of the application, the hardware revision and
 * the bootloader through the version module (MU-04). It changes nothing, so it is allowed in every
 * state: a badge in Error tells which firmware it runs, and the update tool learns which slot of
 * MCUboot runs before it sends an MCUboot update.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <zcbor_common.h>
#include <zcbor_encode.h>

#include <zephyr/mgmt/mcumgr/mgmt/handlers.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt.h>
#include <zephyr/mgmt/mcumgr/mgmt/mgmt_defines.h>
#include <zephyr/mgmt/mcumgr/smp/smp.h>
#include <zephyr/sys/util.h>

#include <tessera/version.h>

#include "usb_transport_management.h"

/** Members of an image map: "image" to "hardware". */
#define USB_TRANSPORT_MANAGEMENT_VERSION_IMAGE_MEMBERS 9

/** Members of the bootloader map, at most: "slot", "valid", "versions", "image". */
#define USB_TRANSPORT_MANAGEMENT_VERSION_BOOTLOADER_MEMBERS 4

/**
 * @brief Encode a member of a map with an unsigned integer value.
 *
 * A failure stays in the error state of the encoder, which the command checks once, at the end
 * (usb_transport_management_version_result()): the encoder checks the room left on every write.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param value Value.
 */
static void usb_transport_management_version_put_uint(zcbor_state_t *state, const char *key,
						      uint32_t value)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_uint32_put(state, value);
}

/**
 * @brief Encode a member of a map with a text value. A failure stays in the error state of the
 * encoder.
 *
 * @param state Encoder state, in a map.
 * @param key   Key, a C string.
 * @param text  Value, a C string.
 */
static void usb_transport_management_version_put_text(zcbor_state_t *state, const char *key,
						      const char *text)
{
	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_tstr_put_term(state, text, SIZE_MAX);
}

/**
 * @brief Result of the command from the error state of the encoder.
 *
 * @param state Encoder state.
 *
 * @retval MGMT_ERR_EOK      Every member was encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer: MCUmgr sends an error
 *                           instead.
 */
static int usb_transport_management_version_result(const zcbor_state_t *state)
{
	return (zcbor_peek_error(state) == ZCBOR_SUCCESS) ? MGMT_ERR_EOK : MGMT_ERR_EMSGSIZE;
}

/**
 * @brief Encode the version information of an image as a member of a map. A failure stays in the
 * error state of the encoder.
 *
 * @param state Encoder state, in a map.
 * @param key   Key of the member, a C string.
 * @param info  Version information.
 */
static void usb_transport_management_version_encode_image(zcbor_state_t *state, const char *key,
							  const struct version_info *info)
{
	char version[VERSION_TEXT_SIZE];
	char branch[VERSION_INFO_BRANCH_SIZE];

	(void)version_format(info, version, sizeof(version));
	/* The branch read from MCUboot may lack its terminator: never read past it. */
	(void)memcpy(branch, info->branch, sizeof(branch));
	branch[sizeof(branch) - 1U] = '\0';

	(void)zcbor_tstr_put_term(state, key, SIZE_MAX);
	(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_VERSION_IMAGE_MEMBERS);
	usb_transport_management_version_put_uint(state, "image", info->image);
	usb_transport_management_version_put_text(state, "version", version);
	usb_transport_management_version_put_uint(state, "counter", info->counter);
	usb_transport_management_version_put_uint(state, "date", info->commit_date);
	usb_transport_management_version_put_uint(state, "commit", info->commit);
	usb_transport_management_version_put_text(state, "branch", branch);
	usb_transport_management_version_put_uint(state, "flags", info->flags);
	usb_transport_management_version_put_uint(state, "keys", info->signing_keys);
	usb_transport_management_version_put_uint(state, "hardware", info->hardware_revision);
	(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_VERSION_IMAGE_MEMBERS);
}

/**
 * @brief Encode the bootloader map: the slots, the one that runs, and the version information of
 * its MCUboot. A failure stays in the error state of the encoder.
 *
 * @param state      Encoder state, in the response map.
 * @param bootloader Version information of the bootloader.
 */
static void
usb_transport_management_version_encode_bootloader(zcbor_state_t *state,
						   const struct version_bootloader *bootloader)
{
	(void)zcbor_tstr_put_lit(state, "bootloader");
	(void)zcbor_map_start_encode(state, USB_TRANSPORT_MANAGEMENT_VERSION_BOOTLOADER_MEMBERS);
	usb_transport_management_version_put_uint(state, "slot", bootloader->active_slot);

	(void)zcbor_tstr_put_lit(state, "valid");
	(void)zcbor_list_start_encode(state, VERSION_BOOTLOADER_SLOT_COUNT);
	for (size_t slot = 0U; slot < VERSION_BOOTLOADER_SLOT_COUNT; slot++) {
		(void)zcbor_bool_put(state, bootloader->valid[slot]);
	}
	(void)zcbor_list_end_encode(state, VERSION_BOOTLOADER_SLOT_COUNT);

	(void)zcbor_tstr_put_lit(state, "versions");
	(void)zcbor_list_start_encode(state, VERSION_BOOTLOADER_SLOT_COUNT);
	for (size_t slot = 0U; slot < VERSION_BOOTLOADER_SLOT_COUNT; slot++) {
		(void)zcbor_uint32_put(state, bootloader->firmware_versions[slot]);
	}
	(void)zcbor_list_end_encode(state, VERSION_BOOTLOADER_SLOT_COUNT);

	if (bootloader->info_known) {
		usb_transport_management_version_encode_image(state, "image", &bootloader->info);
	}
	(void)zcbor_map_end_encode(state, USB_TRANSPORT_MANAGEMENT_VERSION_BOOTLOADER_MEMBERS);
}

/**
 * @brief Version command, read: the version information of the application, the hardware
 * revision and the bootloader.
 *
 * Response: see USB_TRANSPORT_MANAGEMENT_VERSION_COMMAND_VERSION.
 *
 * @param context SMP request and response.
 *
 * @retval MGMT_ERR_EOK      Response encoded.
 * @retval MGMT_ERR_EMSGSIZE The response does not fit in the buffer.
 */
static int usb_transport_management_version_read(struct smp_streamer *context)
{
	zcbor_state_t *state = context->writer->zs;
	struct version_bootloader bootloader;
	uint8_t revision;

	usb_transport_management_version_encode_image(state, "application", version_firmware());
	if (version_hardware_revision_get(&revision) == 0) {
		usb_transport_management_version_put_uint(state, "hardware", revision);
	}
	if (version_bootloader_read(&bootloader) == 0) {
		usb_transport_management_version_encode_bootloader(state, &bootloader);
	}

	return usb_transport_management_version_result(state);
}

/**
 * Commands of the version group, indexed by command. Not formatted by clang-format, which would
 * put each opening brace on a line of its own.
 */
/* clang-format off */
static const struct mgmt_handler usb_transport_management_version_handlers[] = {
	[USB_TRANSPORT_MANAGEMENT_VERSION_COMMAND_VERSION] = {
		.mh_read = usb_transport_management_version_read,
	},
};
/* clang-format on */

/** Version command group. */
static struct mgmt_group usb_transport_management_version_group = {
	.mg_handlers = usb_transport_management_version_handlers,
	.mg_handlers_count = ARRAY_SIZE(usb_transport_management_version_handlers),
	.mg_group_id = USB_TRANSPORT_MANAGEMENT_GROUP_VERSION,
};

/** @brief Register the version group. Called by MCUmgr at start-up. */
static void usb_transport_management_version_register(void)
{
	mgmt_register_group(&usb_transport_management_version_group);
}

/** Registration of the version group with MCUmgr. */
MCUMGR_HANDLER_DEFINE(usb_transport_management_version, usb_transport_management_version_register);
