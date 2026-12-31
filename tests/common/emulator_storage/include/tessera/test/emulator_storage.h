/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @brief Content of the ST25DV and STSAFE-A120 emulators across restarts of native_sim.
 *
 * The emulators keep their content in RAM, which a restart of the native_sim process loses. A
 * power-loss test saves it in a partition of the simulated flash at the moment of the cut, then
 * reboots; the new process, on the same flash file, restores it before it starts the firmware.
 *
 * native_sim executes code in no simulated time: a save followed by sys_reboot(), without a wait
 * between them, is one instant for the firmware, whose other partitions are in the same file.
 *
 * The content is stored as the structures of the build: only the same executable reads it back.
 */

#ifndef TESSERA_TEST_EMULATOR_STORAGE_H_
#define TESSERA_TEST_EMULATOR_STORAGE_H_

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Save the content of both emulators, in place of the saved one.
 *
 * @retval 0  Success.
 * @retval <0 Error of the STSAFE-A120 emulator or of the flash. Nothing valid is stored.
 */
int emulator_storage_save(void);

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
int emulator_storage_restore(void);

/**
 * @brief Erase the saved content, which an earlier run may have left.
 *
 * @retval 0  Success.
 * @retval <0 Error of the flash.
 */
int emulator_storage_erase(void);

#ifdef __cplusplus
}
#endif

#endif /* TESSERA_TEST_EMULATOR_STORAGE_H_ */
