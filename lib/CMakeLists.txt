# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Internal libraries. Add one add_subdirectory_ifdef() per library.

add_subdirectory_ifdef(CONFIG_TESSERA_MODULE_RUNTIME platform/module_runtime)
add_subdirectory_ifdef(CONFIG_TESSERA_POWER platform/power)
add_subdirectory_ifdef(CONFIG_TESSERA_SETTINGS_SERVICE platform/settings)
add_subdirectory_ifdef(CONFIG_TESSERA_VERSION platform/version)
add_subdirectory_ifdef(CONFIG_TESSERA_CRYPTO services/crypto)
add_subdirectory_ifdef(CONFIG_TESSERA_INPUT_SERVICE services/input)
add_subdirectory_ifdef(CONFIG_TESSERA_NFC services/nfc)
add_subdirectory_ifdef(CONFIG_TESSERA_PASSWORD services/password)
add_subdirectory_ifdef(CONFIG_TESSERA_SECURITY_KEY services/security_key)
add_subdirectory_ifdef(CONFIG_TESSERA_TOKEN services/token)
add_subdirectory_ifdef(CONFIG_TESSERA_BLE_TRANSPORT transport/ble)
add_subdirectory_ifdef(CONFIG_TESSERA_USB_TRANSPORT transport/usb)
