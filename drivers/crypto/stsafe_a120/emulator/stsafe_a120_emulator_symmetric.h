/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup stsafe_a120_emulator
 * @brief STSAFE-A120 emulator, internal: the symmetric key slots, defined in
 * stsafe_a120_emulator_symmetric.c.
 *
 * The emulator calls one function per command, with the data of the command after its code; each
 * function fills the data of the response and returns its status (enum
 * stsafe_a120_emulator_status).
 */

#ifndef TESSERA_DRIVERS_CRYPTO_STSAFE_A120_EMULATOR_SYMMETRIC_H_
#define TESSERA_DRIVERS_CRYPTO_STSAFE_A120_EMULATOR_SYMMETRIC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/drivers/stsafe_a120_emulator.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Size of the provisioning control fields of a symmetric key slot: flags and two key bytes. */
#define STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE 3U

/** Symmetric key slots of the emulator. */
struct stsafe_a120_emulator_symmetric_key_table {
	/** Slots, in slot order. */
	struct stsafe_a120_emulator_symmetric_key_slot
		slots[STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT];
	/** Provisioning control fields of each slot, as the device sends them. */
	uint8_t provisioning[STSAFE_A120_EMULATOR_SYMMETRIC_KEY_SLOT_COUNT]
			    [STSAFE_A120_EMULATOR_SYMMETRIC_PROVISIONING_SIZE];
};

/**
 * @brief Reset the slots to those of a new device: empty, every provisioning method forbidden and
 * the change right held.
 *
 * @param table Symmetric key slots.
 */
void stsafe_a120_emulator_symmetric_reset(struct stsafe_a120_emulator_symmetric_key_table *table);

/**
 * @brief Query of the symmetric key table: the number of slots, then a record per slot.
 *
 * @param table Symmetric key slots.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_query_table(
	const struct stsafe_a120_emulator_symmetric_key_table *table, uint8_t *response_data,
	size_t *response_length);

/**
 * @brief Query of the provisioning control fields of a slot.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number.
 * @param command_length Length of the data after the subject tag.
 * @param[out] response_data Control fields.
 * @param[out] response_length Length of the control fields.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_query_provisioning(
	const struct stsafe_a120_emulator_symmetric_key_table *table, const uint8_t *command_data,
	size_t command_length, uint8_t *response_data, size_t *response_length);

/**
 * @brief Put attribute of the provisioning control fields of a slot, once.
 *
 * Allowed while the change right is held; the change right is then given up whatever the new
 * fields say.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number, then the control fields.
 * @param command_length Length of the data after the subject tag.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_put_provisioning(
	struct stsafe_a120_emulator_symmetric_key_table *table, const uint8_t *command_data,
	size_t command_length);

/**
 * @brief Write symmetric key plaintext: key description, then the key, into an empty slot that
 * allows the plaintext method.
 *
 * @param table Symmetric key slots.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_write(struct stsafe_a120_emulator_symmetric_key_table *table,
					     const uint8_t *command_data, size_t command_length);

/**
 * @brief Erase symmetric key slot: any key but a locked one; an empty slot stays empty.
 *
 * @param table Symmetric key slots.
 * @param command_data Slot number.
 * @param command_length Length of the data of the command.
 *
 * @return Response status.
 */
uint8_t stsafe_a120_emulator_symmetric_erase(struct stsafe_a120_emulator_symmetric_key_table *table,
					     const uint8_t *command_data, size_t command_length);

/**
 * @brief Encrypt or Decrypt: sub-command, slot, then the data of the mode of the key.
 *
 * @param table Symmetric key slots.
 * @param encrypt True for Encrypt, false for Decrypt.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Data of the response.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_cipher(const struct stsafe_a120_emulator_symmetric_key_table *table,
				      bool encrypt, const uint8_t *command_data,
				      size_t command_length, uint8_t *response_data,
				      size_t *response_length);

/**
 * @brief Generate MAC or Verify MAC: sub-command, slot, length of the MAC, for Verify MAC the MAC,
 * then the message.
 *
 * @param table Symmetric key slots.
 * @param generate True for Generate MAC, false for Verify MAC.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data MAC, or the verification result.
 * @param[out] response_length Length of the data of the response.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_mac(const struct stsafe_a120_emulator_symmetric_key_table *table,
				   bool generate, const uint8_t *command_data,
				   size_t command_length, uint8_t *response_data,
				   size_t *response_length);

/**
 * @brief Derive keys: HKDF-SHA-256 from the generic secret of a slot, with the salt and the
 * information of the command, one derived key returned in the response.
 *
 * @param table Symmetric key slots.
 * @param command_data Data of the command.
 * @param command_length Length of the data of the command.
 * @param[out] response_data Derived key.
 * @param[out] response_length Length of the derived key.
 *
 * @return Response status.
 */
uint8_t
stsafe_a120_emulator_symmetric_derive(const struct stsafe_a120_emulator_symmetric_key_table *table,
				      const uint8_t *command_data, size_t command_length,
				      uint8_t *response_data, size_t *response_length);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_DRIVERS_CRYPTO_STSAFE_A120_EMULATOR_SYMMETRIC_H_ */
