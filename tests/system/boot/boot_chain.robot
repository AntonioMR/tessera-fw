# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Signed boot chain: b0 boots the newest valid MCUboot of slots S0 and S1, and refuses an MCUboot
image that is unsigned, tampered, signed with a key that is not provisioned or was revoked, or
older than an MCUboot it has booted. The provision data holds the development keys of keys/dev/
(signing key, reserve keys 1 and 2) and the monotonic counter where b0 keeps the highest firmware
version it has booted.

The badge runs the merged image of a sysbuild build. The other MCUboot images come from
scripts/make_boot_test_images.py; each covers its whole slot. The MCUboot update goes in the
secondary slot of the application, and MCUboot installs it in S1. The checks read the log of the
debug image (b0, MCUboot and application), except for the release test, which checks that no
image of the release build writes on the console.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    west build -b tessera/nrf52840 -d build/renode-boot-chain-release app -- -DFILE_SUFFIX=release
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/boot_chain.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Run Keywords    Start The Test Bench
...                 AND    Import Boot Test Image Versions
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain


*** Variables ***
# Flash layout: b0 and its provision data
${B0_START}                 0x0
${B0_SIZE}                  0x7000
${PROVISION_START}          0x7000
${PROVISION_SIZE}           0x1000
# The firmware versions that b0 reads in MCUboot, of the build and of the MCUboot update, come
# from make_boot_test_images.py (suite setup)
# Time for b0 to boot after the refusal, if it wrongly went on
${NO_BOOT_TIME}             2
# Time for the release boot chain to reach the application
${RELEASE_BOOT_TIME}        3


*** Test Cases ***
Signed Boot Chain Starts The Application
    [Tags]    smoke    debug-image    verifies:FR-10
    Power Up The Badge
    Log Should Show    Attempting to boot slot 0.
    Log Should Show    Verifying signature against key 0.
    Log Should Show    Firmware signature verified.
    Log Should Show    Booting MCUboot
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.Battery

Tampered MCUboot Is Refused And The Other Slot Boots
    [Tags]    debug-image    verifies:FR-10
    Program Boot Test Image    mcuboot_s0_tampered.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 0.
    Log Should Show    Firmware validation failed with error -102.
    Log Should Show    Failed to validate, permanently invalidating!
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Firmware signature verified.
    Log Should Show    Booting MCUboot
    Log Should Show    State: Init -> Run.Battery

Tampered MCUboot In Both Slots Stops The Boot
    [Tags]    debug-image    verifies:FR-10
    Program Boot Test Image    mcuboot_s0_tampered.hex
    Program Boot Test Image    mcuboot_s1_tampered.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 0.
    Log Should Show    Failed to validate, permanently invalidating!
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Failed to validate, permanently invalidating!
    Log Should Show    No bootable image found. Aborting boot.
    Log Should Not Show    Booting MCUboot    ${NO_BOOT_TIME}

Unsigned MCUboot Is Refused
    [Tags]    debug-image    verifies:FR-10
    Program Boot Test Image    mcuboot_s0_unsigned.hex
    Program Boot Test Image    s1_erased.hex
    Power Up The Badge
    Log Should Show    Could not find valid firmware validation info.
    Log Should Show    No bootable image found. Aborting boot.
    Log Should Not Show    Booting MCUboot    ${NO_BOOT_TIME}

MCUboot Signed With A Key That Is Not Provisioned Is Refused
    [Tags]    debug-image    verifies:FR-10
    Program Boot Test Image    mcuboot_s0_wrong_key.hex
    Program Boot Test Image    s1_erased.hex
    Power Up The Badge
    Log Should Show    Verifying signature against key 0.
    Log Should Show    Public key didn't match, try next.
    Log Should Show    Verifying signature against key 1.
    Log Should Show    Public key didn't match, try next.
    Log Should Show    Verifying signature against key 2.
    Log Should Show    Public key didn't match, try next.
    Log Should Show    No bootable image found. Aborting boot.
    Log Should Not Show    Booting MCUboot    ${NO_BOOT_TIME}

MCUboot Signed With A Reserve Key Revokes The Signing Key
    [Documentation]    An image verified with reserve key 1 boots and revokes key 0. After
    ...    that, the MCUboot of S1, signed with key 0, is refused.
    [Tags]    debug-image    verifies:FR-10
    Program Boot Test Image    mcuboot_s0_reserve_key_1.hex
    Power Up The Badge
    Log Should Show    Verifying signature against key 1.
    Log Should Show    Invalidating key 0.
    Log Should Show    Firmware signature verified.
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge
    Program Boot Test Image    mcuboot_s0_tampered.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Key 0 has been invalidated, try next.
    Log Should Show    No bootable image found. Aborting boot.
    Log Should Not Show    Booting MCUboot    ${NO_BOOT_TIME}

MCUboot Older Than The Monotonic Counter Is Refused
    [Documentation]    MCUboot installs the MCUboot update in S1, and b0 boots it and raises its
    ...    monotonic counter to the firmware version of the update. With S1 erased, the MCUboot of
    ...    S0, one version older, is refused.
    [Tags]    debug-image    verifies:SW-04
    Program Boot Test Image    mcuboot_update.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 1.
    Log Should Show    Firmware version ${MCUBOOT_UPDATE_FIRMWARE_VERSION}
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge
    Program Boot Test Image    s1_erased.hex
    Power Up The Badge
    Log Should Show    Attempting to boot slot 0.
    ${refusal}=    Catenate    Firmware version (${MCUBOOT_FIRMWARE_VERSION}) is smaller than
    ...    monotonic counter (${MCUBOOT_UPDATE_FIRMWARE_VERSION}).
    Log Should Show    ${refusal}
    Log Should Show    Failed to validate, permanently invalidating!
    Log Should Show    No bootable image found. Aborting boot.
    Log Should Not Show    Booting MCUboot    ${NO_BOOT_TIME}

Bootloader Write-Protects Itself And Its Provision Data
    [Documentation]    On Renode the protection is configured but not enforced: enforcement
    ...    is verified on hardware.
    [Tags]    debug-image    virtual-only
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Flash Region Should Be Write Protected    ${B0_START}    ${B0_SIZE}
    Flash Region Should Be Write Protected    ${PROVISION_START}    ${PROVISION_SIZE}

Release Boot Chain Starts The Application Without Console Output
    [Tags]    release-image    verifies:FR-10
    [Setup]    Prepare The Badge With The Boot Chain    release
    Power Up The Badge
    Console Should Stay Silent    ${RELEASE_BOOT_TIME}
    Application Should Be Running
