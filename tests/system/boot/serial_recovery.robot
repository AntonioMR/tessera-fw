# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Serial recovery of MCUboot, driven with smpmgr as a host does: the commands it serves, an image
upload into the primary slot, the checks of the uploaded image at the next boot (key, security
counter, key revocation), and the idle timeout of recovery mode.

Renode has no USB host for the CDC ACM interface of the product. The suite runs a debug sysbuild
build whose MCUboot serves serial recovery on uart1 instead, bridged to a pseudo-terminal of the
host, with the idle timeout shortened to 10 s (tests/system/boot/serial_recovery_uart.conf and
.overlay). The rest of MCUboot is the product one. The uploads are images of
scripts/make_boot_test_images.py, which also gives their versions. The USB transport is tested on
hardware.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root (the MCUboot fragments of the command line replace those of app/sysbuild/):
    west build -b tessera/nrf52840 -d build/renode-serial-recovery app -- \
        "-Dmcuboot_EXTRA_CONF_FILE=$PWD/app/sysbuild/mcuboot.conf;$PWD/tests/system/boot/serial_recovery_uart.conf" \
        "-Dmcuboot_EXTRA_DTC_OVERLAY_FILE=$PWD/app/sysbuild/mcuboot.overlay;$PWD/tests/system/boot/serial_recovery_uart.overlay"
    python3 scripts/make_boot_test_images.py build/renode-serial-recovery
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/serial_recovery.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench With The Image Versions
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge For Serial Recovery
Test Teardown       Release The Badge

Test Tags           serial-recovery    debug-image


*** Variables ***
# The versions of the images come from make_boot_test_images.py (suite setup): BUILD_VERSION and
# NEWER_VERSION of the application of the build and of the uploads one revision above, and their
# security counters
# Idle timeout of the serial recovery build, in seconds of badge time, and the badge time allowed
# for it to end recovery mode from the entry
${IDLE_TIMEOUT}             10
${IDLE_TIMEOUT_LIMIT}       15
# Badge time between two commands that keep recovery mode open: the timeout less the time of a
# command, with a margin
${COMMAND_GAP}              5
# Commands sent COMMAND_GAP apart, that together last longer than the idle timeout
${COMMANDS_PAST_TIMEOUT}    3
# SMP error of a command that serial recovery does not serve
${NOT_SUPPORTED}            ENOTSUP
# Index of the first reserve key among the verification keys of MCUboot
${FIRST_RESERVE_KEY}        1


*** Test Cases ***
Serial Recovery Serves Image List, Upload And Reset Only
    [Documentation]    The image list answers; echo, image state write and image erase are not
    ...    supported.
    [Tags]    verifies:FR-11
    Enter Recovery Mode With BOOT
    Image List Should Show Version    ${BUILD_VERSION}
    Command Should Not Be Supported    os    echo    hello
    Command Should Not Be Supported    image    state-write    --confirm
    Command Should Not Be Supported    image    erase    1

Badge Without A Valid Application Is Recovered With An Upload
    [Documentation]    MCUboot waits for an image in recovery mode, without the idle timeout. The
    ...    signed image uploaded into the primary slot starts after a reset.
    [Tags]    verifies:MU-03    verifies:MU-01    verifies:SW-13    verifies:FR-11
    Program Boot Test Image    application_tampered.hex
    Connect USB Power
    Power Up The Badge
    Log Should Show    No valid application: waiting for an image
    Log Should Show    Enter the serial recovery mode
    Upload In Recovery Mode    application_recovery.bin
    Image List Should Show Version    ${NEWER_VERSION}
    Send To Serial Recovery    os    reset
    Log Should Show    Security counter raised to ${NEWER_SECURITY_COUNTER}
    Log Should Show    Image version: v${NEWER_VERSION}
    Log Should Show    Jumping to the first image slot
    Log Should Show    Firmware: application ${NEWER_VERSION},
    Log Should Show    State: Init -> Run.UsbPowered

Image Uploaded With Another Key Is Not Started
    [Documentation]    Serial recovery writes any image into the primary slot; MCUboot verifies it
    ...    at the next boot, refuses it and waits for another image.
    [Tags]    verifies:FR-11    verifies:SW-03    verifies:MU-03
    Enter Recovery Mode With BOOT
    Upload In Recovery Mode    application_recovery_wrong_key.bin
    Send To Serial Recovery    os    reset
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    No valid application: waiting for an image
    Log Should Show    Enter the serial recovery mode

Application Older Than The Security Counter Is Not Started After An Upload
    [Documentation]    Serial recovery writes the older image into the primary slot; MCUboot
    ...    compares its counter with the stored one at the next boot, refuses it and waits for
    ...    another image.
    [Tags]    verifies:SW-04    verifies:FR-11    verifies:MU-03
    Program Boot Test Image    application_newer.hex
    Connect USB Power
    Power Up The Badge
    Log Should Show    Security counter raised to ${NEWER_SECURITY_COUNTER}
    Log Should Show    State: Init -> Run.UsbPowered
    Power Down The Badge
    Enter Recovery Mode With BOOT
    Upload In Recovery Mode    application_recovery_older.bin
    Send To Serial Recovery    os    reset
    Log Should Show    ${COUNTER_REFUSAL}
    Log Should Show    Image in the primary slot is not valid!
    Log Should Show    No valid application: waiting for an image
    Log Should Show    Enter the serial recovery mode

Upload Signed With A Reserve Key Revokes The Signing Key At Its First Boot
    [Documentation]    An image written by serial recovery boots without an update operation: its
    ...    first boot revokes the keys before the reserve key that verified it.
    [Tags]    verifies:FW-24    verifies:FR-11
    Enter Recovery Mode With BOOT
    Upload In Recovery Mode    application_recovery_reserve_key_1.bin
    Send To Serial Recovery    os    reset
    Log Should Show    Keys before key ${FIRST_RESERVE_KEY} revoked
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.UsbPowered
    Key Revocation Should Be    ${FIRST_RESERVE_KEY}

Recovery Mode Ends After The Idle Timeout
    [Documentation]    Without a command from the host, MCUboot resets after the idle timeout and
    ...    the application starts: the boot mode was cleared on entry.
    [Tags]    verifies:FW-18
    Enter Recovery Mode With BOOT
    ${idle_seconds}=    Log Line Values    No activity for (\\d+) s: leaving recovery mode
    ...    ${IDLE_TIMEOUT_LIMIT}
    Should Be Equal As Integers    ${idle_seconds}[0]    ${IDLE_TIMEOUT}
    Log Should Show    Jumping to the first image slot
    Log Should Show    State: Init -> Run.UsbPowered

Commands Keep Recovery Mode Open
    [Documentation]    Each command restarts the idle timeout: commands closer together than the
    ...    timeout keep MCUboot in recovery mode longer than the timeout.
    [Tags]    verifies:FW-18
    Enter Recovery Mode With BOOT
    FOR    ${command}    IN RANGE    ${COMMANDS_PAST_TIMEOUT}
        Let The Badge Run    ${COMMAND_GAP}
        Image List Should Show Version    ${BUILD_VERSION}
    END
    Bootloader Should Be Running


*** Keywords ***
Start The Test Bench With The Image Versions
    [Documentation]    Starts the test bench and imports the versions of the images of the serial
    ...    recovery build, with the refusal that MCUboot logs for the application of the build once
    ...    the newer one has raised the security counter.
    Start The Test Bench
    Import Boot Test Image Versions    serial recovery
    ${refusal}=    Catenate    Image security counter value ${BUILD_SECURITY_COUNTER} lower
    ...    than monotonic value ${NEWER_SECURITY_COUNTER}
    Set Suite Variable    ${COUNTER_REFUSAL}    ${refusal}

Enter Recovery Mode With BOOT
    Connect USB Power
    Hold Button    BOOT
    Power Up The Badge
    Log Should Show    Enter the serial recovery mode
    Release Button    BOOT

Image List Should Show Version
    [Arguments]    ${version}
    ${images}=    Send To Serial Recovery    image    state-read
    Should Contain    ${images}    version='${version}'

Command Should Not Be Supported
    [Arguments]    @{command}
    ${output}=    Send To Serial Recovery    @{command}
    Should Contain    ${output}    ${NOT_SUPPORTED}

Upload In Recovery Mode
    [Arguments]    ${image}
    ${path}=    Serial Recovery Test Image    ${image}
    Send To Serial Recovery    image    upload    ${path}
