/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Content of the device emulators across restarts of native_sim. See emulator_storage.h.
 *
 * The partition holds a header, then the content of both emulators. The header has the size and
 * the CRC-32 of the content, and is written last: an interrupted save leaves nothing valid.
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/devicetree.h>
#include <zephyr/drivers/emul.h>
#include <zephyr/storage/flash_map.h>
#include <zephyr/sys/crc.h>
#include <zephyr/sys/util.h>

#include <tessera/drivers/st25dv_emulator.h>
#include <tessera/drivers/stsafe_a120_emulator.h>
#include <tessera/test/emulator_storage.h>

/** Partition of the content (emulator_storage.dtsi). */
#define EMULATOR_STORAGE_PARTITION_ID PARTITION_ID(emulator_partition)

/** First word of a saved content: "EMUL". */
#define EMULATOR_STORAGE_MAGIC 0x4c554d45U

/** First word of an erased partition. */
#define EMULATOR_STORAGE_ERASED UINT32_MAX

/** Header of the saved content. */
struct emulator_storage_header {
	/** EMULATOR_STORAGE_MAGIC. */
	uint32_t magic;
	/** Size of the content. */
	uint32_t size;
	/** CRC-32 of the content. */
	uint32_t crc;
};

/** Content of both emulators. */
struct emulator_storage_content {
	/** NFC tag. */
	struct st25dv_emulator_content st25dv;
	/** Secure element. */
	struct stsafe_a120_emulator_content stsafe_a120;
};

BUILD_ASSERT((sizeof(struct emulator_storage_header) + sizeof(struct emulator_storage_content)) <=
		     PARTITION_SIZE(emulator_partition),
	     "the content of the emulators fits in its partition");

/** Emulator of the NFC tag. */
static const struct emul *const emulator_storage_st25dv =
	EMUL_DT_GET(DT_COMPAT_GET_ANY_STATUS_OKAY(st_st25dv));

/** Emulator of the secure element. */
static const struct emul *const emulator_storage_stsafe_a120 =
	EMUL_DT_GET(DT_COMPAT_GET_ANY_STATUS_OKAY(st_stsafe_a120));

/** Content being saved or restored: too large for a stack. */
static struct emulator_storage_content emulator_storage_content;

/**
 * @brief Compute the CRC-32 of the content in RAM.
 *
 * @return CRC-32.
 */
static uint32_t emulator_storage_crc(void)
{
	return crc32_ieee((const uint8_t *)&emulator_storage_content,
			  sizeof(emulator_storage_content));
}

/**
 * @brief Write the content in RAM to the partition, which is erased.
 *
 * @param area Partition.
 *
 * @retval 0  Success.
 * @retval <0 Error of the flash.
 */
static int emulator_storage_write(const struct flash_area *area)
{
	const struct emulator_storage_header header = {
		.magic = EMULATOR_STORAGE_MAGIC,
		.size = sizeof(emulator_storage_content),
		.crc = emulator_storage_crc(),
	};
	int result = flash_area_write(area, sizeof(header), &emulator_storage_content,
				      sizeof(emulator_storage_content));

	if (result == 0) {
		result = flash_area_write(area, 0, &header, sizeof(header));
	}

	return result;
}

/**
 * @brief Read the partition into the content in RAM, and check it.
 *
 * @param area Partition.
 *
 * @retval 0        Success.
 * @retval -ENOENT  Nothing is saved.
 * @retval -EBADMSG The saved content is damaged, or of another build.
 * @retval <0       Error of the flash.
 */
static int emulator_storage_read(const struct flash_area *area)
{
	struct emulator_storage_header header;
	int result = flash_area_read(area, 0, &header, sizeof(header));

	if (result != 0) {
		return result;
	}
	if (header.magic == EMULATOR_STORAGE_ERASED) {
		return -ENOENT;
	}
	if ((header.magic != EMULATOR_STORAGE_MAGIC) ||
	    (header.size != sizeof(emulator_storage_content))) {
		return -EBADMSG;
	}

	result = flash_area_read(area, sizeof(header), &emulator_storage_content,
				 sizeof(emulator_storage_content));
	if (result != 0) {
		return result;
	}

	return (header.crc == emulator_storage_crc()) ? 0 : -EBADMSG;
}

/**
 * @brief Save the content of both emulators, in place of the saved one.
 *
 * @retval 0  Success.
 * @retval <0 Error of the STSAFE-A120 emulator or of the flash. Nothing valid is stored.
 */
int emulator_storage_save(void)
{
	const struct flash_area *area;
	int result = emulator_storage_erase();

	if (result != 0) {
		return result;
	}

	st25dv_emulator_get_content(emulator_storage_st25dv, &emulator_storage_content.st25dv);
	result = stsafe_a120_emulator_get_content(emulator_storage_stsafe_a120,
						  &emulator_storage_content.stsafe_a120);
	if (result != 0) {
		return result;
	}

	result = flash_area_open(EMULATOR_STORAGE_PARTITION_ID, &area);
	if (result != 0) {
		return result;
	}
	result = emulator_storage_write(area);
	flash_area_close(area);

	return result;
}

/**
 * @brief Start both emulators again with the saved content.
 *
 * Call it after the start-up of the drivers and of the test pairing of the secure element, which
 * writes its host key slot, and before the modules start.
 *
 * @retval 0        Success.
 * @retval -ENOENT  Nothing is saved. The emulators are unchanged.
 * @retval -EBADMSG The saved content is damaged. The emulators are unchanged.
 * @retval <0       Error of the flash or of the emulators.
 */
int emulator_storage_restore(void)
{
	const struct flash_area *area;
	int result = flash_area_open(EMULATOR_STORAGE_PARTITION_ID, &area);

	if (result != 0) {
		return result;
	}
	result = emulator_storage_read(area);
	flash_area_close(area);
	if (result != 0) {
		return result;
	}

	result = st25dv_emulator_set_content(emulator_storage_st25dv,
					     &emulator_storage_content.st25dv);
	if (result != 0) {
		return result;
	}

	return stsafe_a120_emulator_set_content(emulator_storage_stsafe_a120,
						&emulator_storage_content.stsafe_a120);
}

/**
 * @brief Erase the saved content, which an earlier run may have left.
 *
 * @retval 0  Success.
 * @retval <0 Error of the flash.
 */
int emulator_storage_erase(void)
{
	const struct flash_area *area;
	int result = flash_area_open(EMULATOR_STORAGE_PARTITION_ID, &area);

	if (result != 0) {
		return result;
	}
	result = flash_area_erase(area, 0, area->fa_size);
	flash_area_close(area);

	return result;
}
