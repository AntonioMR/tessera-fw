# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
MCUboot verifies the application on every boot, in the primary slot, and before it installs an
update from the secondary slot: it refuses an image that is unsigned, tampered or signed with
another key. It also installs an MCUboot update in the slot of b0 that does not run (S1), and b0
then boots it.

MCUboot refuses an application whose security counter, derived from its version, is lower than the
counter it stores in its own flash page: an older update, and an older image in the primary slot on
every boot. It raises the stored counter when an update is installed permanently, or boots without a
swap; not while an update is on trial. The checks read the stored counter in the flash.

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
# Security counters of these versions: major << 24 + minor << 16 + revision
${BUILD_SECURITY_COUNTER}     0
${UPDATE_SECURITY_COUNTER}    1
# Refusal of an image older than the stored counter, in the log of MCUboot
${COUNTER_REFUSAL}
...    Image security counter value ${BUILD_SECURITY_COUNTER} lower than monotonic value
...    ${UPDATE_SECURITY_COUNTER}
# Firmware version that b0 reads in the MCUboot update (one above the build)
${MCUBOOT_UPDATE_FIRMWARE_VERSION}    2
# Time for MCUboot to start the application after the refusal, if it wrongly went on
${NO_BOOT_TIME}             2
# Flash layout: MCUboot slots S0 and S1, together, and the page of the security counter
${MCUBOOT_SLOTS_START}      0x8000
${MCUBOOT_SLOTS_SIZE}       0x28000
${SECURITY_COUNTER_PAGE_START}    0xFF000
${SECURITY_COUNTER_PAGE_SIZE}     0x1000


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

Permanent Update Raises The Security Counter Once
    [Documentation]    The swap of a confirmed update stores its counter. The next boot starts the
    ...    same image and writes nothing.
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update_permanent.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Security counter raised to ${UPDATE_SECURITY_COUNTER}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${UPDATE_SECURITY_COUNTER}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image version: ${UPDATE_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${UPDATE_SECURITY_COUNTER}

Update Older Than The Security Counter Is Refused
    [Documentation]    MCUboot erases the older update and starts the installed application.
    [Tags]    verifies:SW-04
    Install The Newer Application
    Program Boot Test Image    application_downgrade.hex
    Power Up The Badge
    Log Should Show    ${COUNTER_REFUSAL}
    Log Should Show    Image in the secondary slot is not valid!
    Log Should Show    Image version: ${UPDATE_VERSION}
    Log Should Show    State: Init -> Run.Battery

Update To The Installed Version Is Accepted
    [Documentation]    An equal counter is accepted: the same version can be installed again.
    [Tags]    verifies:SW-04
    Install The Newer Application
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Image version: ${UPDATE_VERSION}
    Log Should Show    State: Init -> Run.Battery

Application Older Than The Security Counter Is Refused
    [Documentation]    MCUboot checks the counter on every boot: an older image written into the
    ...    primary slot without an update does not start.
    [Tags]    verifies:SW-04
    Install The Newer Application
    Program Boot Test Image    application_older.hex
    Power Up The Badge
    Log Should Show    ${COUNTER_REFUSAL}
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Application Without A Security Counter Is Refused
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_without_security_counter.hex
    Power Up The Badge
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Update On Trial Does Not Raise The Security Counter
    [Documentation]    The counter of an update on trial is stored once the application confirms
    ...    it: until then MCUboot can still go back to the previous image.
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Image version: ${UPDATE_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be

MCUboot Write-Protects The Security Counter Before An Update On Trial Starts
    [Documentation]    The application cannot lower the counter, even before it confirms its
    ...    image. On Renode the protection is configured but not enforced: enforcement is verified
    ...    on hardware.
    [Tags]    virtual-only
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Flash Region Should Be Write Protected
    ...    ${SECURITY_COUNTER_PAGE_START}    ${SECURITY_COUNTER_PAGE_SIZE}


*** Keywords ***
Install The Newer Application
    [Documentation]    The application one revision above the build, in the primary slot as serial
    ...    recovery writes it: its first boot raises the counter. The badge ends powered off.
    Program Boot Test Image    application_newer.hex
    Power Up The Badge
    Log Should Show    Security counter raised to ${UPDATE_SECURITY_COUNTER}
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge
