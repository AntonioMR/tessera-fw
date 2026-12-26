# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
NFR-05: a cold boot, from a reset or a wake-up from System OFF until the application is ready, takes
no more than the documented time, the verifications of the bootloaders included: b0 verifies
MCUboot, then MCUboot verifies the application. The application shows that it is ready, its Run
state, with the start pattern of LED-2: the boot ends at its first lit step.

The time grows with the size of the application, which MCUboot hashes at every boot: the limit
applies to the release image of the largest size that the primary slot holds
(application_full_size.hex of scripts/make_boot_test_images.py), on USB power and on battery. The
other tests report the time of other boots without a limit: the release image of the build, the
debug image, BOOT held on battery, a pin reset, the first boot of an update (swap and self-tests)
and the entry into recovery mode.

Renode does not run at the speed of the hardware: Measure The Boot Time estimates it from the
instructions executed between the boot milestones, the waits, and the start-up of the crystal
(tests/system/resources/boot_timing.py, docs/boot_latency.md). Each test writes the report of its
segments to boot-latency/ in the output directory. Renode does not model System OFF: a wake-up runs
the boot of a reset, timed on the hardware.

Run on Renode with scripts/run_renode_tests.sh, which builds the images, or by hand from the
repository root:
    west build -b tessera/nrf52840 -d build/renode-boot-chain app
    west build -b tessera/nrf52840 -d build/renode-boot-chain-release app -- -DFILE_SUFFIX=release
    python3 scripts/make_boot_test_images.py build/renode-boot-chain
    python3 scripts/make_boot_test_images.py build/renode-boot-chain-release
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/boot_latency.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With The Boot Chain    release
Test Teardown       Release The Badge

Test Tags           boot-chain


*** Variables ***
# NFR-05: the longest cold boot, in milliseconds (docs/requirements.md)
${NFR_05_BOOT_TIME_MS}      1000
# Badge time given to a boot before its milestones are read, in seconds: a normal boot takes less
# than 0.3 s on Renode; the first boot of an update swaps the slots and runs the self-tests first
${BOOT_TIME}                1
${UPDATE_BOOT_TIME}         2


*** Test Cases ***
Largest Application Boots Within The NFR-05 Time On USB Power
    [Tags]    release-image    verifies:NFR-05
    Program Boot Test Image    application_full_size.hex
    Watch The Boot Milestones
    Connect USB Power
    Power Up The Badge
    ${boot_time_ms}=    Measure The Boot Time    application    ${BOOT_TIME}
    Boot Time Should Be Within NFR-05    ${boot_time_ms}

Largest Application Boots Within The NFR-05 Time On Battery
    [Tags]    release-image    verifies:NFR-05
    Program Boot Test Image    application_full_size.hex
    Watch The Boot Milestones
    Power Up The Badge
    ${boot_time_ms}=    Measure The Boot Time    application    ${BOOT_TIME}
    Boot Time Should Be Within NFR-05    ${boot_time_ms}

Boot Time Of The Release Image Of The Build
    [Documentation]    The application at its size today, on battery.
    [Tags]    release-image
    Watch The Boot Milestones
    Power Up The Badge
    Measure The Boot Time    application    ${BOOT_TIME}

Boot Time Of The Largest Debug Image
    [Documentation]    The debug image logs on the console and checks more, on USB power.
    [Tags]    debug-image
    [Setup]    Prepare The Badge With The Boot Chain
    Program Boot Test Image    application_full_size.hex
    Watch The Boot Milestones
    Connect USB Power
    Power Up The Badge
    Log Should Show    State: Init -> Run.UsbPowered
    Measure The Boot Time    application    ${BOOT_TIME}

Boot Time With BOOT Held On Battery
    [Documentation]    MCUboot debounces BOOT before it ignores it without USB power.
    [Tags]    release-image
    Program Boot Test Image    application_full_size.hex
    Watch The Boot Milestones
    Hold Button    BOOT
    Power Up The Badge
    Measure The Boot Time    application    ${BOOT_TIME}

Boot Time After A Pin Reset
    [Documentation]    The boot that follows a reset of a running badge, on USB power: the boot of
    ...    a wake-up from System OFF too.
    [Tags]    release-image
    Program Boot Test Image    application_full_size.hex
    Connect USB Power
    Power Up The Badge
    Let The Badge Run    ${BOOT_TIME}
    Watch The Boot Milestones
    Press The Reset Button
    Measure The Boot Time    application    ${BOOT_TIME}

Boot Time Of The First Boot Of An Update
    [Documentation]    MCUboot installs the update, then the application runs its self-tests and
    ...    confirms it before its Run state, on battery.
    [Tags]    release-image
    Program Boot Test Image    application_update.hex
    Watch The Boot Milestones
    Power Up The Badge
    Measure The Boot Time    application    ${UPDATE_BOOT_TIME}

Boot Time Of The Entry Into Recovery Mode
    [Documentation]    BOOT held with USB power: MCUboot lights LED-2 when it enters recovery mode.
    [Tags]    release-image
    Program Boot Test Image    application_full_size.hex
    Watch The Boot Milestones
    Connect USB Power
    Hold Button    BOOT
    Power Up The Badge
    Measure The Boot Time    recovery mode    ${BOOT_TIME}


*** Keywords ***
Boot Time Should Be Within NFR-05
    [Documentation]    The boot time, in milliseconds, is at most the NFR-05 time.
    [Arguments]    ${boot_time_ms}
    Should Be True    ${boot_time_ms} <= ${NFR_05_BOOT_TIME_MS}
    ...    Boot time ${boot_time_ms} ms, above the ${NFR_05_BOOT_TIME_MS} ms of NFR-05
