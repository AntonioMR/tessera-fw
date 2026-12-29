# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The fault service records every fatal fault in retained RAM, with the module that caused it, then
reboots the badge; the next boot reports the fault. A CPU fault is recorded by the fatal error
handler; the supervisor records a work item that runs beyond its job time limit, and feeds the
hardware watchdog only while every module is healthy, so a supervisor that stops lets the watchdog
reset the badge.

A module that causes 3 fatal resets in consecutive unstable boots is quarantined: the application
does not start it and runs degraded, with the error code of the module. The faults of the
application, which cannot be left out, count as faults that no module caused: 3 of them keep the
badge in Error. A boot that stays 60 s in Run is stable and clears the counters, as does a reset
from the RESET switch, which is not a fault.

The faults are injected by the test bench, not by the firmware: the badge holds no test code. The
NFC content service is the faulty module: it is not essential, and its init runs at every boot. An
access through a null pointer faults at once: the MPU guards the first bytes of the address space.
The checks read the log of the debug application, built without bootloaders.

Run on Renode with scripts/run_renode_tests.sh, or by hand from the repository root:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/fault/fault_handling.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
${FAULTY_MODULE}            nfc
# Error code of the NFC content service, and its bit in the mask of the quarantined modules (the
# fifth module in the start order: application, settings service, security log, power, NFC
# content)
${FAULTY_MODULE_ERROR_CODE}    5
${FAULTY_MODULE_MASK}    0x00000010
${NO_QUARANTINE_MASK}       0x00000000
# Error code of the faults that no module caused
${UNATTRIBUTABLE_ERROR_CODE}    3
# Reason of Zephyr for a data access fault (K_ERR_ARM_MEM_DATA_ACCESS)
${DATA_ACCESS_FAULT}        19
# Reset causes of the hwinfo API: pin reset, watchdog
${RESET_CAUSE_PIN}          0x00000001
${RESET_CAUSE_WATCHDOG}     0x00000010
# Watchdog timeout, in seconds: the reset comes at the latest this long after the supervisor stops
${WATCHDOG_TIMEOUT}         15
# Time in Run without a fault that makes the boot stable (60 s), with a margin
${STABLE_BOOT_TIME}         65
# Time for a fault that must not happen to show
${NO_FAULT_TIME}            3
# Log lines: the fatal error handler before it reboots, and the core dump of the debug build
${FATAL_ERROR_RECORDED}     Fatal error ${DATA_ACCESS_FAULT} recorded: rebooting
${CORE_DUMP_START}          \#CD:BEGIN#
${CORE_DUMP_END}            \#CD:END#


*** Test Cases ***
Module That Hangs Is Reset By The Supervisor
    [Documentation]    The init of the module never ends: the supervisor finds its work item
    ...    beyond its job time limit and reboots, and the next boot reports the fault with the
    ...    module.
    [Tags]    verifies:FW-04    verifies:FW-05
    Make A Module Hang    ${FAULTY_MODULE}
    Power Up The Badge
    Log Should Show    Watchdog started
    Pause The Badge At The Log Line
    ...    Supervision fault of module ${FAULTY_MODULE}: job too long
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    Reset by a fault: job too long in module ${FAULTY_MODULE}
    Log Should Show    State: Init -> Run.Battery
    Log Should Not Show    Supervision fault    ${NO_FAULT_TIME}

CPU Fault In A Module Is Recorded With The Module
    [Documentation]    The init of the module writes through a null pointer: the fatal error
    ...    handler records the fault with the module and reboots, after the core dump of the
    ...    debug build, and the next boot reports the fault.
    [Tags]    verifies:FW-05
    Make A Module Fault    ${FAULTY_MODULE}
    Power Up The Badge
    Log Should Show    ${CORE_DUMP_START}
    Log Should Show    ${CORE_DUMP_END}
    Pause The Badge At The Log Line    ${FATAL_ERROR_RECORDED}
    Stop Injecting Faults
    Resume The Badge
    Log Should Show
    ...    Reset by a fault: fatal error in module ${FAULTY_MODULE}, reason ${DATA_ACCESS_FAULT},
    Log Should Show    State: Init -> Run.Battery

Stopped Supervisor Lets The Watchdog Reset The Badge
    [Documentation]    The supervisor no longer feeds the watchdog, whose reset is reported at the
    ...    next boot as a fault that no module caused.
    [Tags]    verifies:FW-04    verifies:FW-05
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Stop The Supervisor
    Let The Badge Run    ${WATCHDOG_TIMEOUT}
    Log Should Show    Reset cause ${RESET_CAUSE_WATCHDOG}
    Log Should Show    Reset by a fault: watchdog expiry in module unattributable
    Log Should Show    State: Init -> Run.Battery

Module Faulting In Consecutive Boots Is Quarantined
    [Documentation]    After the third fault the application does not start the module and runs
    ...    degraded, with its error code. The injected fault stays: the module never starts.
    [Tags]    verifies:FW-06
    Make A Module Fault    ${FAULTY_MODULE}
    Power Up The Badge
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Reset by a fault: fatal error in module ${FAULTY_MODULE}
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Reset by a fault: fatal error in module ${FAULTY_MODULE}
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Reset by a fault: fatal error in module ${FAULTY_MODULE}
    Log Should Show    Module ${FAULTY_MODULE} quarantined: 3 faults
    Log Should Show    State: Init -> Run.Battery
    Log Should Show
    ...    Error code ${FAULTY_MODULE_ERROR_CODE}, quarantined modules ${FAULTY_MODULE_MASK}
    Log Should Not Show    Fatal error    ${NO_FAULT_TIME}

Faults That No Module Caused Keep The Badge In Error
    [Documentation]    The application faults at three boots in a row: the fourth boot stays in
    ...    Error. The fault is no longer injected at that boot.
    [Tags]    verifies:FW-06
    Make A Module Fault    application
    Power Up The Badge
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Reset by a fault: fatal error in module application
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Reset by a fault: fatal error in module application
    Pause The Badge At The Log Line    ${FATAL_ERROR_RECORDED}
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    Reset by a fault: fatal error in module application
    Log Should Show    State: Init -> Error
    Log Should Show
    ...    Error code ${UNATTRIBUTABLE_ERROR_CODE}, quarantined modules ${NO_QUARANTINE_MASK}

Stable Boot Clears The Fault Counters
    [Documentation]    After a fault, the next boot stays in Run without a fault for the stable
    ...    boot time.
    [Tags]    verifies:FW-06
    Skip The Time While The Badge Sleeps
    Make A Module Fault    ${FAULTY_MODULE}
    Power Up The Badge
    Pause The Badge At The Log Line    ${FATAL_ERROR_RECORDED}
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    Reset by a fault: fatal error in module ${FAULTY_MODULE}
    Log Should Show    State: Init -> Run.Battery
    Let The Badge Run    ${STABLE_BOOT_TIME}
    Log Should Show    Stable boot: fault counters cleared

Reset Button Is Not A Fault And Clears The Fault Counters
    [Documentation]    After a fault, a reset from the RESET switch is reported as a pin reset,
    ...    not as a fault, and starts the count again.
    [Tags]    verifies:FW-06    verifies:FR-08
    Make A Module Fault    ${FAULTY_MODULE}
    Power Up The Badge
    Pause The Badge At The Log Line    ${FATAL_ERROR_RECORDED}
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    Reset by a fault: fatal error in module ${FAULTY_MODULE}
    Log Should Show    State: Init -> Run.Battery
    Press The Reset Button
    Log Should Show    Reset cause ${RESET_CAUSE_PIN}
    Log Should Show    Fault counters cleared: pin reset or another image
    Log Should Not Show    Reset by a fault    ${NO_FAULT_TIME}
