# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
USB power: the USB transport puts the USB device on the bus when VBUS arrives and takes it off
when VBUS goes, and the firmware keeps running. No host is attached, so nothing enumerates the
device. The checks read the log of the debug image.

Run on Renode from the repository root, after building the debug application without
bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/usb/usb_power.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Test Cases ***
Device Goes On The Bus With USB Power At Power-Up
    [Tags]    smoke
    Connect USB Power
    Power Up The Badge
    Log Should Show    USB device on the bus

Device Goes On The Bus When USB Power Arrives
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Connect USB Power
    Log Should Show    USB device on the bus

Device Goes Off The Bus When USB Power Goes
    Connect USB Power
    Power Up The Badge
    Log Should Show    USB device on the bus
    Disconnect USB Power
    Log Should Show    USB device off the bus
    Connect USB Power
    Log Should Show    USB device on the bus
