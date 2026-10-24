# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
MCUboot verifies the application on every boot, in the primary slot, and before it installs an
update from the secondary slot: it refuses an image that is unsigned, tampered or signed with
another key. It also installs an MCUboot update in the slot of b0 that does not run (S1), and b0
then boots it.

The badge runs the merged image of the debug sysbuild build. The other images come from
scripts/make_boot_test_images.py; each covers its whole slot, and the updates are marked for
installation at the next boot. MCUboot verifies with the signing key of the MCUboot build. The
checks read the log of b0, MCUboot and the application.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/mcuboot.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain    debug-image


*** Variables ***
# Version of the application of the build, and of the updates (revision one above)
${BUILD_VERSION}            v0.0.0
${UPDATE_VERSION}           v0.0.1
# Firmware version that b0 reads in the MCUboot update (one above the build)
${MCUBOOT_UPDATE_FIRMWARE_VERSION}    2
# Time for MCUboot to start the application after the refusal, if it wrongly went on
${NO_BOOT_TIME}             2
# Flash layout: MCUboot slots S0 and S1, together
${MCUBOOT_SLOTS_START}      0x8000
${MCUBOOT_SLOTS_SIZE}       0x28000


*** Test Cases ***
Tampered Application Is Refused
    [Tags]    verifies:FR-10    verifies:SW-03
    Program Boot Test Image    application_tampered.hex
    Power Up The Badge
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Unsigned Application Is Refused
    [Tags]    verifies:FR-10    verifies:SW-03
    Program Boot Test Image    application_unsigned.hex
    Power Up The Badge
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Application Signed With Another Key Is Refused
    [Tags]    verifies:FR-10    verifies:SW-03
    Program Boot Test Image    application_wrong_key.hex
    Power Up The Badge
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Signed Update Is Installed And Started
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Image version: ${UPDATE_VERSION}
    Log Should Show    State: Init -> Run.Battery

Update Signed With Another Key Is Refused
    [Documentation]    MCUboot erases the update and starts the installed application.
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update_wrong_key.hex
    Power Up The Badge
    Log Should Show    Image in the secondary slot is not valid!
    Log Should Show    Image version: ${BUILD_VERSION}
    Log Should Show    State: Init -> Run.Battery

MCUboot Write-Protects Its Slots Before The Application Starts
    [Documentation]    On Renode the protection is configured but not enforced: enforcement
    ...    is verified on hardware.
    [Tags]    virtual-only
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Flash Region Should Be Write Protected    ${MCUBOOT_SLOTS_START}    ${MCUBOOT_SLOTS_SIZE}

MCUboot Update Is Installed In The Other Slot And Booted
    [Documentation]    MCUboot runs from S0, copies the update to S1 and restarts. b0 then boots
    ...    S1, whose firmware version is higher, and the application starts.
    [Tags]    verifies:SW-02
    Program Boot Test Image    mcuboot_update.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 0.
    Log Should Show    Starting swap using nsib algorithm.
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Firmware version ${MCUBOOT_UPDATE_FIRMWARE_VERSION}
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.Battery
