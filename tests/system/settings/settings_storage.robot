# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The settings storage of the badge: NVS on the storage partition, on the flash model of Renode.

At its first start the settings service finds an empty storage, and writes its schema once the
application runs; the schema is read again after a power loss. A storage whose content is lost
does not mount: a confirmed image erases it once the application runs, and goes on with the
defaults. An update on trial never changes the storage: its self-test fails, MCUboot reverts it,
and the previous image recovers the storage.

The badge runs the merged image of the debug sysbuild build, and the update on trial comes from
scripts/make_boot_test_images.py.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/settings/settings_storage.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench With The Image Versions
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain    debug-image


*** Variables ***
# Badge time for the first writes of the settings service once the application runs
${FIRST_WRITE_TIME}         1


*** Test Cases ***
Settings Storage Is Created At The First Start And Kept Across A Power Loss
    [Documentation]    The first start finds a new storage, and writes its schema once the
    ...    application runs. After a power loss the next start reads it.
    [Tags]    verifies:FW-12
    Power Up The Badge
    Log Should Show    Settings loaded: schema new
    Log Should Show    State: Init -> Run.Battery
    Let The Badge Run    ${FIRST_WRITE_TIME}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Settings loaded: schema found
    Log Should Show    State: Init -> Run.Battery

Unreadable Settings Storage Is Erased Once The Badge Runs
    [Documentation]    A storage whose content is lost does not mount: the confirmed image starts
    ...    with the defaults and erases the storage once the application runs. The erased storage
    ...    takes the schema again and is read after a power loss.
    [Tags]    verifies:FW-12
    Corrupt The Settings Storage
    Power Up The Badge
    Log Should Show    Cannot read the settings storage
    Log Should Show    State: Init -> Run.Battery
    Log Should Show    Unreadable settings storage erased
    Let The Badge Run    ${FIRST_WRITE_TIME}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Settings loaded: schema found

Update On Trial Leaves An Unreadable Settings Storage As It Is
    [Documentation]    The settings service of an update on trial checks that the storage can be
    ...    read: here it cannot, the self-test fails and the update goes to Revert without a write
    ...    to the storage, which the badge checks while it stops at that step. MCUboot goes back to
    ...    the previous image, a confirmed one, which erases the storage once it runs.
    [Tags]    verifies:FW-13    virtual-only
    Corrupt The Settings Storage
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Self-test: the settings storage cannot be read
    Pause The Badge At The Log Line    State: Init -> Revert
    Settings Storage Should Still Be Corrupted
    Resume The Badge
    Log Should Show    Image index: 0, Swap type: revert
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    Cannot read the settings storage
    Log Should Show    State: Init -> Run.Battery
    Log Should Show    Unreadable settings storage erased


*** Keywords ***
Start The Test Bench With The Image Versions
    [Documentation]    Starts the test bench and imports the versions of the boot test images.
    Start The Test Bench
    Import Boot Test Image Versions
