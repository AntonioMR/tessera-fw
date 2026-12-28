# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Recovery mode of MCUboot: serial recovery over USB, entered only with USB power, when BOOT is held
at reset (USER is ignored), when the application has requested the bootloader through the boot
mode, or when no valid application is left. The recovery hook of MCUboot logs the request it
honours or ignores; MCUboot then checks the images and enters recovery mode, where LED-2 shows the
bootloader pattern (500 ms on, 1500 ms off). A reset leaves it, and the hook resets the badge when
USB power goes away; LED-2 is then off until the application starts. Without a valid application
and without USB power, the hook turns the badge off (System OFF) instead.

Renode has no USB host, so the tests check the entry into recovery mode and the ways out, not
serial recovery: serial_recovery.robot runs serial recovery on a UART instead, with a test build of
MCUboot. The idle timeout of 5 minutes is checked there, shortened, and in a build check.

The badge runs the merged image of a sysbuild build. The checks read the log of the debug image,
except for the release test, which checks LED-2 and that nothing is written on the console.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    west build -b tessera/nrf52840 -d build/renode-boot-chain-release app -- -DFILE_SUFFIX=release
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/recovery.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain


*** Variables ***
# Time for the release boot chain to reach recovery mode
${RECOVERY_START_TIME}      2
# Extra time of the console check: it also covers what the console received since power-up, so
# the badge only runs a little longer in recovery mode
${RELEASE_SILENCE_TIME}     0.001
# Bootloader pattern of LED-2, and the badge time that holds two of its periods from the entry into
# recovery mode, with the edge that closes the last step
${BOOTLOADER_PATTERN}       on 500 off 1500
${BOOTLOADER_PATTERN_TIME}    5
# Badge time of the application with USER still held: longer than the extra-long press threshold
${USER_HELD_AFTER_START}    6


*** Test Cases ***
BOOT Held With USB Power Enters Recovery Mode
    [Tags]    smoke    debug-image    verifies:FR-09    verifies:SW-10    verifies:FR-07
    Connect USB Power
    Hold Button    BOOT
    Watch LED    LED-2
    Power Up The Badge
    Log Should Show    BOOT held with USB power: recovery requested
    Log Should Show    Enter the serial recovery mode
    LED Should Be On    LED-2
    LED Should Show Pattern    LED-2    ${BOOTLOADER_PATTERN}    ${BOOTLOADER_PATTERN_TIME}
    ...    cycles=2
    Bootloader Should Be Running

BOOT Held On Battery Boots The Application
    [Tags]    debug-image    verifies:FR-09    verifies:SW-10
    Hold Button    BOOT
    Power Up The Badge
    Log Should Show    BOOT held without USB power: ignored
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.Battery

USER Held With USB Power Boots The Application
    [Documentation]    MCUboot reads BOOT only: USER held at reset requests no recovery, and the
    ...    application ignores the press until its release.
    [Tags]    debug-image    verifies:FR-09    verifies:SW-10
    Connect USB Power
    Hold Button    USER
    Power Up The Badge
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.UsbPowered
    Log Should Not Show    Gesture:    ${USER_HELD_AFTER_START}

Bootloader Request Of The Application Enters Recovery Mode
    [Documentation]    BOOT is still held when the application reboots: the hook honours the
    ...    boot mode first, so the log shows the request of the application.
    [Tags]    debug-image    verifies:SW-13    verifies:FR-09    verifies:FR-07
    Connect USB Power
    Power Up The Badge
    Log Should Show    State: Init -> Run.UsbPowered
    Hold Button    BOOT
    Log Should Show    Gesture accepted: bootloader
    Log Should Show    Rebooting into the bootloader
    Watch LED    LED-2
    Log Should Show    Recovery requested by the application
    Log Should Show    Enter the serial recovery mode
    LED Should Be On    LED-2
    LED Should Show Pattern    LED-2    ${BOOTLOADER_PATTERN}    ${BOOTLOADER_PATTERN_TIME}
    ...    cycles=2
    Bootloader Should Be Running

Bootloader Request Without USB Power Boots The Application
    [Documentation]    The cable was unplugged between the request of the application and the
    ...    reboot: the badge starts with the boot mode set, on battery.
    [Tags]    debug-image    verifies:FR-09
    Set The Boot Mode To The Bootloader
    Power Up The Badge
    Log Should Show    Recovery request without USB power: ignored
    Log Should Show    State: Init -> Run.Battery
    Boot Mode Should Be Normal

A Reset Leaves Recovery Mode
    [Documentation]    MCUboot clears the boot mode when it enters recovery mode: the next reset,
    ...    without BOOT, boots the application.
    [Tags]    debug-image    verifies:FW-18
    Connect USB Power
    Hold Button    BOOT
    Power Up The Badge
    Log Should Show    Enter the serial recovery mode
    Power Down The Badge
    Release Button    BOOT
    Power Up The Badge
    Pause The Badge At The Log Line    Jumping to the first image slot
    LED Should Be Off    LED-2
    Log Should Show    State: Init -> Run.UsbPowered

Removing USB Power Leaves Recovery Mode
    [Documentation]    The hook checks USB power once per second in recovery mode, and resets the
    ...    badge without it: the application starts on the battery.
    [Tags]    debug-image
    Connect USB Power
    Hold Button    BOOT
    Power Up The Badge
    Log Should Show    Enter the serial recovery mode
    Release Button    BOOT
    Disconnect USB Power
    Log Should Show    USB power removed: leaving recovery mode
    Pause The Badge At The Log Line    Jumping to the first image slot
    LED Should Be Off    LED-2
    Log Should Show    State: Init -> Run.Battery

No Valid Application With USB Power Enters Recovery Mode
    [Documentation]    The image in the primary slot is not valid: MCUboot waits for a new image
    ...    in recovery mode.
    [Tags]    debug-image    verifies:MU-03    verifies:FR-07
    Program Boot Test Image    application_tampered.hex
    Connect USB Power
    Watch LED    LED-2
    Power Up The Badge
    Log Should Show    Unable to find bootable image
    Log Should Show    No valid application: waiting for an image
    Log Should Show    Enter the serial recovery mode
    LED Should Be On    LED-2
    LED Should Show Pattern    LED-2    ${BOOTLOADER_PATTERN}    ${BOOTLOADER_PATTERN_TIME}
    ...    cycles=2
    Bootloader Should Be Running

No Valid Application On Battery Turns The Badge Off
    [Documentation]    Without USB power no host can send an image: the hook turns the badge off
    ...    until USB power wakes it up, and the badge then waits in recovery mode.
    [Tags]    debug-image    verifies:MU-03
    Program Boot Test Image    application_tampered.hex
    Power Up The Badge
    Log Should Show    Unable to find bootable image
    Log Should Show    No valid application on battery: System OFF until USB power
    Badge Should Be In System OFF
    Power Down The Badge
    Connect USB Power
    Power Up The Badge
    Log Should Show    No valid application: waiting for an image
    Log Should Show    Enter the serial recovery mode

Release Image Enters Recovery Mode Without Console Output
    [Tags]    release-image    verifies:FR-09    verifies:FR-07
    [Setup]    Prepare The Badge With The Boot Chain    release
    Connect USB Power
    Hold Button    BOOT
    Watch LED    LED-2
    Power Up The Badge
    LED Should Turn On    LED-2    ${RECOVERY_START_TIME}
    LED Should Show Pattern    LED-2    ${BOOTLOADER_PATTERN}    ${BOOTLOADER_PATTERN_TIME}
    ...    cycles=2
    Bootloader Should Be Running
    Console Should Stay Silent    ${RELEASE_SILENCE_TIME}
