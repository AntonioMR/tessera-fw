/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * @file
 * @ingroup password
 * @brief Password keyboard service, internal: what the files of the module share.
 *
 * password_module.c holds the requests of the API, the state and the listeners;
 * password_module_typing.c holds the keyboard and the typing. Everything runs on the module queue,
 * except the keyboard callbacks and password_module_set_trusted_phone(), which only record and
 * queue work.
 */

#ifndef TESSERA_PASSWORD_MODULE_H_
#define TESSERA_PASSWORD_MODULE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <tessera/application.h>
#include <tessera/module_runtime.h>
#include <tessera/password.h>

/* The password keyboard module, defined in password_module.c. */
MODULE_RUNTIME_DECLARE(password);

/**
 * @brief Record whether the trusted phone is connected over BLE.
 *
 * Until the trusted phone is implemented, nothing in the image calls it: the phone is never
 * connected, and no password is typed complete. The integration tests call it. May be called from
 * any thread.
 *
 * @param connected The trusted phone is connected.
 */
void password_module_set_trusted_phone(bool connected);

/**
 * @brief Tell whether the trusted phone is connected.
 *
 * @retval true  It is: the complete passwords may be typed.
 * @retval false It is not.
 */
bool password_module_trusted_phone_connected(void);

/**
 * @brief Erase a buffer that held a password, so that no copy stays in memory.
 *
 * @param buffer Buffer to erase.
 * @param size Size of the buffer in bytes.
 */
void password_module_erase(uint8_t *buffer, size_t size);

/**
 * @brief Read bytes of the password data zone.
 *
 * @param offset Offset in the data zone.
 * @param[out] buffer Bytes read.
 * @param size Number of bytes.
 *
 * @retval 0           Success.
 * @retval -EPERM      The unit is not paired with the secure element.
 * @retval -ESHUTDOWN  The crypto service is stopped.
 * @retval -EIO        No answer, corrupted response, not an STSAFE-A120.
 */
int password_module_read(size_t offset, uint8_t *buffer, size_t size);

/**
 * @brief Read and check the area header.
 *
 * @retval 0        An area of this format.
 * @retval -EBADMSG The area holds data of another format.
 * @return Otherwise an error of password_module_read().
 */
int password_module_check_area(void);

/**
 * @brief Get the state of the service.
 *
 * @return State last published, or about to be.
 */
struct password_state_message password_module_get_state(void);

/**
 * @brief Publish the state if it changed.
 *
 * @param state New state.
 */
void password_module_set_state(const struct password_state_message *state);

/**
 * @brief Update the state after an access to the secure element that failed.
 *
 * -EPERM and -ESHUTDOWN make the slots unavailable. -EIO and -EBADMSG also clear the health.
 * Other results change nothing.
 *
 * @param result Result of the access.
 */
void password_module_record_failure(int result);

/**
 * @brief Initialise the typing: work items and registration of the keyboard.
 *
 * Called by the init function of the module, before the USB transport initialises the USB device.
 *
 * @retval 0  Success.
 * @retval <0 Error of password_keyboard_register().
 */
int password_module_typing_init(void);

/**
 * @brief React to the application state: stop the typing outside Run on USB power, or when the
 * application ends its typing user mode.
 *
 * @param message Application state.
 */
void password_module_typing_on_application_state(const struct application_state_message *message);

/**
 * @brief React to an application event: type the slot of an accepted password gesture.
 *
 * @param message Application event.
 */
void password_module_typing_on_application_event(const struct application_event_message *message);

#endif /* TESSERA_PASSWORD_MODULE_H_ */
