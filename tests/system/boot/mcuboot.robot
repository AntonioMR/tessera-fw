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

An update on trial is confirmed by the application once its checks pass: the self-test of Init, the
start of every module and the self-test of the secure element. MCUboot then keeps it, and raises the
counter at the next boot. An update that fails its checks is not confirmed: the badge reboots, and
MCUboot goes back to the previous image and reports the revert to the application, which logs it.
A failure is made with the hardware-revision straps of another board, or a secure element that does
not answer, during the boot of the update only. An update that hangs before its checks end is
never confirmed either: the supervisor finds the work item beyond its job time limit and reboots,
and MCUboot goes back to the previous image, which reports the fault and the revert.

While MCUboot installs or reverts an update, LED-2 shows the bootloader pattern, which starts lit;
the swap is short on Renode, which gives the flash no erase time, so the checks read LED-2 lit at
the start of the swap and off when the application starts (a CPU hook at its reset entry).

MCUboot verifies the application with three keys: the signing key and two reserve keys. An
application verified with a reserve key revokes every key before it, permanently, at its first boot
without an update operation: an update on trial revokes nothing until it is confirmed, a reverted
one nothing. MCUboot then refuses any image signed with a revoked key. The checks read the index of
the first valid key that MCUboot stores in its own flash page.

MCUboot and the application log their version information at start-up: the application its own,
the firmware version of the MCUboot of each slot of b0, which slot runs, and the version
information of that MCUboot, read from its slot.

The badge runs the merged image of the debug sysbuild build. The other images come from
scripts/make_boot_test_images.py, with the file of their versions; each covers its whole slot, and
the updates are marked for installation at the next boot. MCUboot verifies with the signing key of
the MCUboot build. The checks read the log of b0, MCUboot and the application.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/mcuboot.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench With The Image Versions
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain    debug-image


*** Variables ***
# The versions of the images come from make_boot_test_images.py (suite setup): BUILD_VERSION and
# NEWER_VERSION of the application of the build and of the images one revision above, their
# security counters, and the firmware versions of the MCUboot of the build and of the MCUboot update
# Time for MCUboot to start the application after the refusal, if it wrongly went on
${NO_BOOT_TIME}             2
# LED-2 after a revert: the application start flashes, then the refused flashes from 750 ms after the
# start (steps in milliseconds), and the badge time to run for them
${START_THEN_REFUSED}       3*(on 50 off 200) on 100 off 100 on 100
${LED_PATTERN_TIME}         2
# Time for the application to report a revert, if it wrongly reported it again
${NO_REPORT_TIME}           2
# Hardware revision of the build, and of another board: a self-test failure of the application
${BUILD_HARDWARE_REVISION}    0
${OTHER_HARDWARE_REVISION}    1
# Flash layout: MCUboot slots S0 and S1, together, and the page of the security counter
${MCUBOOT_SLOTS_START}      0x8000
${MCUBOOT_SLOTS_SIZE}       0x28000
${SECURITY_COUNTER_PAGE_START}    0xFF000
${SECURITY_COUNTER_PAGE_SIZE}     0x1000
# Flash page of the first valid key of MCUboot
${KEY_REVOCATION_PAGE_START}      0xFE000
${KEY_REVOCATION_PAGE_SIZE}       0x1000
# Indices of the verification keys of MCUboot: the signing key, then the reserve keys
${SIGNING_KEY}                    0
${FIRST_RESERVE_KEY}              1
${SECOND_RESERVE_KEY}             2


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
    [Documentation]    The application of the update reports its own version.
    [Tags]    verifies:SW-04    verifies:MU-04
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Firmware: application ${NEWER_VERSION},
    Log Should Show    State: Init -> Run.Battery

LED-2 Shows The Bootloader Pattern While An Update Is Installed
    [Documentation]    The pattern starts lit when MCUboot starts the swap, and stops with LED-2 off
    ...    before MCUboot starts the application.
    [Tags]    verifies:FR-07    virtual-only
    Program Boot Test Image    application_update.hex
    Record The LED At The Start Of The Application    LED-2
    Power Up The Badge
    Pause The Badge At The Log Line    Starting swap using move algorithm.
    LED Should Be On    LED-2
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    State: Init -> Run.Battery
    LED Should Have Been Off At The Start Of The Application    LED-2

Update Signed With Another Key Is Refused
    [Documentation]    MCUboot erases the update and starts the installed application.
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update_wrong_key.hex
    Power Up The Badge
    Log Should Show    Image in the secondary slot is not valid!
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    State: Init -> Run.Battery

MCUboot Write-Protects Its Slots Before The Application Starts
    [Documentation]    On Renode the protection is configured but not enforced: enforcement
    ...    is verified on hardware.
    [Tags]    verifies:FW-17    virtual-only
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Flash Region Should Be Write Protected    ${MCUBOOT_SLOTS_START}    ${MCUBOOT_SLOTS_SIZE}

Boot Chain Reports Its Versions At Start-Up
    [Documentation]    MCUboot of S0 logs its version information. The application logs its own,
    ...    then the slots of b0, both with the MCUboot of the build, S0 running, and the version
    ...    information of the MCUboot of S0.
    [Tags]    verifies:MU-04
    Power Up The Badge
    ${mcuboot}=    Catenate    MCUboot S0 version ${MCUBOOT_FIRMWARE_VERSION},
    ...    built with ${BUILD_VERSION},
    ${slots}=    Catenate    Bootloader slots: S0 version ${MCUBOOT_FIRMWARE_VERSION},
    ...    S1 version ${MCUBOOT_FIRMWARE_VERSION}; S0 runs
    Log Should Show    Tessera ${mcuboot}
    Log Should Show    Jumping to the first image slot
    Log Should Show    Firmware: application ${BUILD_VERSION},
    Log Should Show    ${slots}
    Log Should Show    Bootloader: ${mcuboot}
    Log Should Show    State: Init -> Run.Battery

MCUboot Update Is Installed In The Other Slot And Booted
    [Documentation]    MCUboot runs from S0, copies the update to S1 and restarts. b0 then boots
    ...    S1, whose firmware version is higher, and the application starts. The MCUboot of S1
    ...    and the application report the firmware version of the update, and that S1 runs.
    [Tags]    verifies:SW-02    verifies:MU-04
    Program Boot Test Image    mcuboot_update.hex
    Power Up The Badge
    ${mcuboot}=    Catenate    MCUboot S1 version ${MCUBOOT_UPDATE_FIRMWARE_VERSION},
    ...    built with ${BUILD_VERSION},
    ${slots}=    Catenate    Bootloader slots: S0 version ${MCUBOOT_FIRMWARE_VERSION},
    ...    S1 version ${MCUBOOT_UPDATE_FIRMWARE_VERSION}; S1 runs
    Log Should Show    Attempting to boot slot 0.
    Log Should Show    Starting swap using nsib algorithm.
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Firmware version ${MCUBOOT_UPDATE_FIRMWARE_VERSION}
    Log Should Show    Tessera ${mcuboot}
    Log Should Show    Jumping to the first image slot
    Log Should Show    ${slots}
    Log Should Show    Bootloader: ${mcuboot}
    Log Should Show    State: Init -> Run.Battery

Permanent Update Raises The Security Counter Once
    [Documentation]    The swap of a confirmed update stores its counter. The next boot starts the
    ...    same image and writes nothing.
    [Tags]    verifies:SW-04
    Program Boot Test Image    application_update_permanent.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Security counter raised to ${NEWER_SECURITY_COUNTER}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${NEWER_SECURITY_COUNTER}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${NEWER_SECURITY_COUNTER}

Update Older Than The Security Counter Is Refused
    [Documentation]    MCUboot erases the older update and starts the installed application.
    [Tags]    verifies:SW-04
    Install The Newer Application
    Program Boot Test Image    application_downgrade.hex
    Power Up The Badge
    Log Should Show    ${COUNTER_REFUSAL}
    Log Should Show    Image in the secondary slot is not valid!
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    State: Init -> Run.Battery

Update To The Installed Version Is Accepted
    [Documentation]    An equal counter is accepted: the same version can be installed again.
    [Tags]    verifies:SW-04
    Install The Newer Application
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Starting swap using move algorithm.
    Log Should Show    Image version: v${NEWER_VERSION}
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

Healthy Update On Trial Is Confirmed And Kept
    [Documentation]    The application confirms an update on trial whose checks pass. The counter
    ...    is stored at the next boot only: until then MCUboot could still go back to the previous
    ...    image.
    [Tags]    verifies:FW-13    verifies:SW-04
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: test
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Image in test mode confirmed
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be
    Update Report Should Be Clear
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: none
    Log Should Show    Security counter raised to ${NEWER_SECURITY_COUNTER}
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${NEWER_SECURITY_COUNTER}

Failing Update On Trial Is Reverted And Reported
    [Documentation]    An update on trial whose self-test fails is not confirmed: the badge reboots,
    ...    MCUboot goes back to the previous image and reports the revert, which the application
    ...    logs once. MCUboot confirms the previous image again, so the counter takes its
    ...    version, never the one of the update. The straps of another board fail the self-test of
    ...    the update; the right straps are back before the previous image starts. LED-2 shows the
    ...    bootloader pattern during the revert, then the revert as a refused gesture once the
    ...    application start flashes have had their time.
    [Tags]    verifies:FW-13    verifies:SW-04    verifies:SW-11    verifies:FR-07    virtual-only
    Set Hardware Revision Straps    ${OTHER_HARDWARE_REVISION}
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Pause The Badge At The Log Line    State: Init -> Revert
    Set Hardware Revision Straps    ${BUILD_HARDWARE_REVISION}
    Watch LED    LED-2
    Record The LED At The Start Of The Application    LED-2
    Resume The Badge
    Log Should Show    Image index: 0, Swap type: revert
    Log Should Show    Revert reported to the application
    Pause The Badge At The Log Line    Starting swap using move algorithm.
    LED Should Be On    LED-2
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    Update v${NEWER_VERSION}+0 reverted by the bootloader
    Log Should Show    State: Init -> Run.Battery
    LED Should Have Been Off At The Start Of The Application    LED-2
    LED Should Show Pattern    LED-2    ${START_THEN_REFUSED}    ${LED_PATTERN_TIME}
    Update Report Should Be Clear
    Security Counter Should Be    ${BUILD_SECURITY_COUNTER}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: none
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Not Show    reverted by the bootloader    ${NO_REPORT_TIME}

Update On Trial Is Reverted When The Secure Element Does Not Answer
    [Documentation]    The crypto service checks that the secure element answers before the
    ...    application confirms an update on trial. The secure element is silent during the boot
    ...    of the update only.
    [Tags]    verifies:FW-13    virtual-only
    Program Boot Test Image    application_update.hex
    Make The Secure Element Stop Answering
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Secure element did not answer the self-test
    Pause The Badge At The Log Line    State: Init -> Revert
    Make The Secure Element Answer Again
    Resume The Badge
    Log Should Show    Image index: 0, Swap type: revert
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    Update v${NEWER_VERSION}+0 reverted by the bootloader
    Log Should Show    State: Init -> Run.Battery

Update On Trial That Hangs Is Reverted And Reported
    [Documentation]    The init of the application of the update never ends, so the update is
    ...    never confirmed: the supervisor reboots the badge, MCUboot goes back to the previous
    ...    image and reports the revert, and the previous image reports the fault and the revert.
    ...    The counter takes the version of the previous image, never the one of the update. The
    ...    hang is injected during the boot of the update only.
    [Tags]    verifies:FW-13    verifies:FW-04    verifies:FW-05    verifies:SW-04
    Program Boot Test Image    application_update.hex
    Make A Module Hang    application
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Pause The Badge At The Log Line    Supervision fault of module application: job too long
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    Image index: 0, Swap type: revert
    Log Should Show    Revert reported to the application
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    Reset by a fault: job too long in module application
    Log Should Show    Update v${NEWER_VERSION}+0 reverted by the bootloader
    Log Should Show    State: Init -> Run.Battery
    Security Counter Should Be    ${BUILD_SECURITY_COUNTER}

Programmed Application Failing Its Self-Test Goes To Error
    [Documentation]    An application programmed in the primary slot, not installed as an update,
    ...    is confirmed: a failed self-test leads it to Error, and the badge does not reboot.
    [Tags]    verifies:FW-13    verifies:FW-14    virtual-only
    Set Hardware Revision Straps    ${OTHER_HARDWARE_REVISION}
    Power Up The Badge
    Log Should Show    State: Init -> Error
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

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

Application Signed With A Reserve Key Revokes The Signing Key
    [Documentation]    The first boot of the application stores the first reserve key as the first
    ...    valid key. The next boot writes nothing.
    [Tags]    verifies:FW-24
    Install The Application Signed With The First Reserve Key
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be    ${FIRST_RESERVE_KEY}

Image Signed With A Revoked Key Is Refused
    [Documentation]    Once the signing key is revoked, the application of the build, signed with it,
    ...    is refused in the primary slot.
    [Tags]    verifies:FW-24
    Install The Application Signed With The First Reserve Key
    Program Boot Test Image    application_older.hex
    Power Up The Badge
    Log Should Show    Key ${SIGNING_KEY} is revoked
    Log Should Show    Unable to find bootable image
    Log Should Not Show    Jumping to the first image slot    ${NO_BOOT_TIME}

Update Signed With A Revoked Key Is Refused
    [Documentation]    Once the signing key is revoked, an update signed with it is refused and
    ...    erased; the installed application starts.
    [Tags]    verifies:FW-24
    Install The Application Signed With The First Reserve Key
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Key ${SIGNING_KEY} is revoked
    Log Should Show    Image in the secondary slot is not valid!
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    State: Init -> Run.Battery

Update Signed With A Reserve Key Revokes The Signing Key Once Confirmed
    [Documentation]    The boot of the update on trial revokes nothing. The application confirms it,
    ...    and the next boot, without an update operation, revokes the signing key.
    [Tags]    verifies:FW-24    verifies:FW-13
    Program Boot Test Image    application_update_reserve_key_1.hex
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: test
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Image in test mode confirmed
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: none
    Log Should Show    Keys before key ${FIRST_RESERVE_KEY} revoked
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be    ${FIRST_RESERVE_KEY}

Failing Update Signed With A Reserve Key Is Reverted Without A Revocation
    [Documentation]    An update on trial signed with a reserve key that fails its self-test is
    ...    reverted: the signing key stays valid, at the revert and at the next boot.
    [Tags]    verifies:FW-24    verifies:FW-13    virtual-only
    Set Hardware Revision Straps    ${OTHER_HARDWARE_REVISION}
    Program Boot Test Image    application_update_reserve_key_1.hex
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Pause The Badge At The Log Line    State: Init -> Revert
    Set Hardware Revision Straps    ${BUILD_HARDWARE_REVISION}
    Resume The Badge
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: none
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be

Second Reserve Key Revokes The First Reserve Key
    [Documentation]    After the first reserve key, an application signed with the second one
    ...    revokes it too: each revocation takes the next slot of the page.
    [Tags]    verifies:FW-24
    Install The Application Signed With The First Reserve Key
    Program Boot Test Image    application_reserve_key_2.hex
    Power Up The Badge
    Log Should Show    Keys before key ${SECOND_RESERVE_KEY} revoked
    Log Should Show    State: Init -> Run.Battery
    Key Revocation Should Be    ${FIRST_RESERVE_KEY}    ${SECOND_RESERVE_KEY}

MCUboot Write-Protects The Key Revocation Page Before The Application Starts
    [Documentation]    The application cannot make a revoked key valid again. On Renode the
    ...    protection is configured but not enforced: enforcement is verified on hardware.
    [Tags]    verifies:FW-24    virtual-only
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Flash Region Should Be Write Protected
    ...    ${KEY_REVOCATION_PAGE_START}    ${KEY_REVOCATION_PAGE_SIZE}


*** Keywords ***
Start The Test Bench With The Image Versions
    [Documentation]    Starts the test bench and imports the versions of the boot test images,
    ...    with the refusal that MCUboot logs for the application of the build once the newer one
    ...    has raised the security counter.
    Start The Test Bench
    Import Boot Test Image Versions
    ${refusal}=    Catenate    Image security counter value ${BUILD_SECURITY_COUNTER} lower
    ...    than monotonic value ${NEWER_SECURITY_COUNTER}
    Set Suite Variable    ${COUNTER_REFUSAL}    ${refusal}

Install The Application Signed With The First Reserve Key
    [Documentation]    The application of the build signed with the first reserve key, in the
    ...    primary slot: its first boot revokes the signing key. The badge ends powered off.
    Program Boot Test Image    application_reserve_key_1.hex
    Power Up The Badge
    Log Should Show    Keys before key ${FIRST_RESERVE_KEY} revoked
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge

Install The Newer Application
    [Documentation]    The application one revision above the build, in the primary slot as serial
    ...    recovery writes it: its first boot raises the counter. The badge ends powered off.
    Program Boot Test Image    application_newer.hex
    Power Up The Badge
    Log Should Show    Security counter raised to ${NEWER_SECURITY_COUNTER}
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge
