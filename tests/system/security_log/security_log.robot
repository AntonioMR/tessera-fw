# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The security event log across the start-ups of the badge, on the flash model of Renode.

The log keeps its events in the settings storage, and its state in retained RAM: a reset keeps the
state, which counts the start-ups. After a power loss the RAM is lost: the log reads its events
from the storage, and the start-up after that of its latest event comes next. The updates show
in the log: the first start-up knows no version yet, a later start-up of another version records
the installation, an update on trial records it once the image is confirmed, and a reverted update
records the revert without the events of the update. Renode does not model the wake-up from System
OFF: a reset after it stands for the wake-up, whose RAM the hardware keeps powered.

The checks read the log of the debug image, which logs the number, the type and the detail of each
new event (the types of include/tessera/security_log.h: 9 firmware installed, 10 update reverted).
The application records the outcome of an update in Init, and the log takes an event as held
until it reads the state that the application publishes for a confirmed image: the event line and
the line of the Run state come in either order, so the checks never wait for one after the other.
The update refused by the bootloader needs an upload on the management interface, which Renode
does not run: its decision is tested with the unit tests of the application.

The badge runs the merged image of the debug sysbuild build, and the updates come from
scripts/make_boot_test_images.py.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/security_log/security_log.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench With The Image Versions
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain
Test Teardown       Release The Badge

Test Tags           boot-chain    debug-image


*** Variables ***
# Badge time for the writes of the log and of the settings service once the application runs
${WRITE_TIME}               1
# Time for an event that must not happen to show
${NO_EVENT_TIME}            3
# Types of the events, and their details (include/tessera/security_log.h)
${FIRMWARE_INSTALLED}       9
${UPDATE_REVERTED}          10
${TEST_CONFIRMED}           1
${NEW_VERSION}              2
${REVERTED_VERSION_KNOWN}    1
${HELD}                     , held until the image is confirmed


*** Test Cases ***
Events Are Kept Across A Reset And Read Again After A Power Loss
    [Documentation]    The first start-up records nothing. A permanent update is recorded at the
    ...    start-up of the new version. A reset keeps the state of the log, the start-up count
    ...    goes on; after a power loss the log reads its event from the storage, and counts on
    ...    from the start-up of that event.
    [Tags]    verifies:FW-25
    Start The Badge For The First Time
    Program Boot Test Image    application_update_permanent.hex
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Log read from the storage: start-up 1, 0 events, latest event 0
    Log Should Show    Event 1: type ${FIRMWARE_INSTALLED}, detail ${NEW_VERSION}
    Let The Badge Run    ${WRITE_TIME}
    Press The Reset Button
    Log Should Show    Log state kept: start-up 2, latest event 1
    Log Should Show    State: Init -> Run.Battery
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Log read from the storage: start-up 2, 1 events, latest event 1
    Log Should Show    State: Init -> Run.Battery
    Log Should Not Show    Event 2:    ${NO_EVENT_TIME}

Update On Trial Is Recorded Once It Is Confirmed
    [Documentation]    The installation of an update on trial waits in the retained state until
    ...    the application confirms the image, then it is written: a power loss after it reads the
    ...    event from the storage.
    [Tags]    verifies:FW-25    verifies:FW-13
    Start The Badge For The First Time
    Program Boot Test Image    application_update.hex
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: test
    Log Should Show    Event 1: type ${FIRMWARE_INSTALLED}, detail ${TEST_CONFIRMED}${HELD}
    Log Should Show    Image in test mode confirmed
    Log Should Show    State: Init -> Run.Battery
    Let The Badge Run    ${WRITE_TIME}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Image index: 0, Swap type: none
    Log Should Show    Log read from the storage: start-up 2, 1 events, latest event 1

Reverted Update Is Recorded Without The Events Of The Update
    [Documentation]    The update on trial records its installation, held until a confirmation
    ...    that never comes: its self-test fails, the secure element being silent, and the events
    ...    of the update are dropped. MCUboot goes back to the previous image, which keeps the state
    ...    of the log and records the revert with the version of the update.
    [Tags]    verifies:FW-25    verifies:FW-13    virtual-only
    Start The Badge For The First Time
    Program Boot Test Image    application_update.hex
    Make The Secure Element Stop Answering
    Power Up The Badge
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Event 1: type ${FIRMWARE_INSTALLED}, detail ${TEST_CONFIRMED}${HELD}
    Log Should Show    Secure element did not answer the self-test
    Pause The Badge At The Log Line    State: Init -> Revert
    Make The Secure Element Answer Again
    Resume The Badge
    Log Should Show    Events of the reverted image dropped
    Log Should Show    Image index: 0, Swap type: revert
    Log Should Show    Image version: v${BUILD_VERSION}
    Log Should Show    Log state kept: start-up 2, latest event 0
    Log Should Show    Event 1: type ${UPDATE_REVERTED}, detail ${REVERTED_VERSION_KNOWN}
    Let The Badge Run    ${WRITE_TIME}
    Power Down The Badge
    Power Up The Badge
    Log Should Show    Log read from the storage: start-up 3, 1 events, latest event 1
    Log Should Show    State: Init -> Run.Battery

State Of The Log Is Kept Across System OFF
    [Documentation]    The deep sleep of the badge keeps the retained RAM powered: the wake-up,
    ...    a reset on Renode, keeps the state of the log and counts on.
    [Tags]    verifies:FW-25    virtual-only
    Power Up The Badge
    Log Should Show    Log read from the storage: start-up 1, 0 events, latest event 0
    Log Should Show    State: Init -> Run.Battery
    Hold Button    USER
    Log Should Show    Deep sleep at the release of the button
    Release Button    USER
    Log Should Show    Entering System OFF
    Badge Should Be In System OFF
    Press The Reset Button
    Log Should Show    Log state kept: start-up 2, latest event 0
    Log Should Show    State: Init -> Run.Battery


*** Keywords ***
Start The Test Bench With The Image Versions
    [Documentation]    Starts the test bench and imports the versions of the boot test images.
    Start The Test Bench
    Import Boot Test Image Versions

Start The Badge For The First Time
    [Documentation]    The build runs once on an empty storage: the log knows its version from
    ...    then on. The badge is powered off at the end.
    Power Up The Badge
    Log Should Show    Log read from the storage: start-up 1, 0 events, latest event 0
    Log Should Show    State: Init -> Run.Battery
    Let The Badge Run    ${WRITE_TIME}
    Log Should Not Show    Event 1:    ${NO_EVENT_TIME}
    Power Down The Badge
