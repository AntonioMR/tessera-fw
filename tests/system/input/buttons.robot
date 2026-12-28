# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Buttons: gestures of BOOT and USER and the state changes they cause, with USB power and on
battery. The checks read the log of the debug image: the gesture recognised by the input service,
its outcome in the application, and the application states.

Run on Renode from the repository root, after building the debug application without
bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/input/buttons.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
# Presses away from the thresholds of the input service, in seconds: long 1 s to 3 s,
# extra-long 5 s or more
${LONG_PRESS}           1.5
# Badge time during which no gesture may appear
${QUIET_TIME}           2
# Longer than the extra-long press threshold
${HELD_AT_START}        6


*** Test Cases ***
Extra-Long Press Of USER On Battery Enters Deep Sleep At Its Release
    [Documentation]    USER held when System OFF arms it would wake the badge at once: the deep
    ...    sleep waits for its release.
    [Tags]    verifies:SW-10    verifies:FW-10
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    USER
    Log Should Show    Gesture: extra-long press on USER
    Log Should Show    Gesture accepted: deep sleep
    Log Should Show    Deep sleep at the release of the button
    Log Should Not Show    SystemOff    ${QUIET_TIME}
    Release Button    USER
    Log Should Show    State: Run.Battery -> SystemOff

USB Power Cancels The Deep Sleep That Waits For The Release
    [Tags]    verifies:FW-10
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    USER
    Log Should Show    Deep sleep at the release of the button
    Connect USB Power
    Log Should Show    Deep sleep cancelled: power source changed
    Log Should Show    State: Run.Battery -> Run.UsbPowered
    Release Button    USER
    Log Should Not Show    SystemOff    ${QUIET_TIME}

Extra-Long Press Of USER In Error On Battery Enters Deep Sleep At Its Release
    [Documentation]    In Error, entered here on a board of another revision, only the bootloader
    ...    and deep sleep act.
    [Tags]    verifies:SW-10    verifies:FW-10    virtual-only
    Set Hardware Revision Straps    1
    Power Up The Badge
    Log Should Show    State: Init -> Error
    Hold Button    USER
    Log Should Show    Gesture accepted: deep sleep
    Log Should Show    Deep sleep at the release of the button
    Log Should Not Show    SystemOff    ${QUIET_TIME}
    Release Button    USER
    Log Should Show    State: Error -> SystemOff

Extra-Long Press Of USER With USB Power Has No Action
    [Documentation]    Neither the bootloader nor deep sleep: the extra-long press of USER is free
    ...    with USB power.
    [Tags]    verifies:SW-10
    Connect USB Power
    Power Up The Badge
    Log Should Show    State: Init -> Run.UsbPowered
    Hold Button    USER
    Log Should Show    Gesture: extra-long press on USER
    Release Button    USER
    Log Should Not Show    Gesture accepted    ${QUIET_TIME}
    Boot Mode Should Be Normal

Double Press Of BOOT On Battery Has No Action
    [Documentation]    Deep sleep is the extra-long press of USER: the double press of BOOT is free.
    [Tags]    verifies:SW-10
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Press Button    BOOT    times=2
    Log Should Show    Gesture: double press on BOOT
    Log Should Not Show    Gesture accepted    ${QUIET_TIME}

Extra-Long Press With USB Power Enters The Bootloader
    [Documentation]    Without bootloaders the application boots again, with the boot mode
    ...    that MCUboot would read (system/boot/recovery.robot runs the boot chain).
    [Tags]    verifies:SW-10    verifies:FR-09    verifies:SW-13
    Connect USB Power
    Power Up The Badge
    Log Should Show    State: Init -> Run.UsbPowered
    Hold Button    BOOT
    Log Should Show    Gesture: extra-long press on BOOT
    Log Should Show    Gesture accepted: bootloader
    Log Should Show    State: Run.UsbPowered -> EnterBootloader
    Log Should Show    Rebooting into the bootloader
    Boot Mode Should Request The Bootloader

Extra-Long Press On Battery Does Not Enter The Bootloader
    [Tags]    verifies:SW-10    verifies:FR-09
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    BOOT
    Log Should Show    Gesture: extra-long press on BOOT
    Release Button    BOOT
    Log Should Not Show    EnterBootloader    ${QUIET_TIME}
    Boot Mode Should Be Normal

Long Press Is Refused While BLE Advertising Cannot Be Switched
    [Tags]    verifies:SW-10
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Press Button    BOOT    held=${LONG_PRESS}
    Log Should Show    Gesture: long press on BOOT
    Log Should Show    Gesture refused: BLE advertising on or off

Button Held At Power-Up Is Ignored Until Its Release
    [Documentation]    The press that woke the badge, or BOOT held at reset, is not a gesture.
    [Tags]    verifies:SW-10
    Hold Button    BOOT
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Log Should Not Show    Gesture:    ${HELD_AT_START}
    Release Button    BOOT
    Log Should Not Show    Gesture:    ${QUIET_TIME}
    Press Button    BOOT    times=2
    Log Should Show    Gesture: double press on BOOT

USER Held At Power-Up Is Ignored Until Its Release
    [Documentation]    Held past the extra-long press threshold, the press that woke the badge
    ...    gives no gesture: no deep sleep. USER gives gestures after its release.
    [Tags]    verifies:SW-10
    Hold Button    USER
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Log Should Not Show    Gesture:    ${HELD_AT_START}
    Release Button    USER
    Log Should Not Show    Gesture:    ${QUIET_TIME}
    Press Button    USER
    Log Should Show    Gesture: short press on USER
