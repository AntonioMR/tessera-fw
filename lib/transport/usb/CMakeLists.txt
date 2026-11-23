# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

zephyr_library_named(tessera_usb_transport)
zephyr_library_sources(
  usb_transport_channels.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_USB_TRANSPORT_MODULE
  usb_transport_device.c
  usb_transport_module.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT
  usb_transport_management.c
  usb_transport_management_system.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_VCARD
  usb_transport_management_vcard.c
)
zephyr_library_sources_ifdef(CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_PASSWORD
  usb_transport_management_password.c
)
