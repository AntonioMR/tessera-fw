# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
LED-2 System Status: the patterns that the LED service shows for the system state, measured on the
edges of LED-2 with their badge time. Each step must last its time within the tolerance of the
backend. The patterns come from the LED indication scheme (docs/led_indication_scheme.md); the
states are reached through the interfaces of the badge: power-up, USB cable and charger, buttons,
and faults injected by the test bench. The update reverted by the bootloader is checked with the
boot chain, in system/boot/mcuboot.robot.

The time skips ahead while the processor sleeps: the edges keep their spacing, and the long error
patterns take little time to run. Not after System OFF: Renode keeps the CPU asleep and the
watchdog counting, so the time would skip to the watchdog reset while the test bench checks LED-2.

Run on Renode with scripts/run_renode_tests.sh, or by hand from the repository root:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/led/led_patterns.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge To Watch LED-2
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
# Patterns of LED-2, steps in milliseconds (syntax in tests/system/resources/led_pattern.py). A
# one-shot ends with its last lit step.
${APPLICATION_START}        2*(on 50 off 200) on 50
${ACCEPTED}                 on 500
${REFUSED}                  on 100 off 100 on 100
# Lit from the long press threshold (1 s) to the discarded press threshold (3 s) of the press
${BUTTON_HELD}              on 2000
# A press held past the extra-long press threshold (5 s): held, then the accepted one-shot
${HELD_THEN_ACCEPTED}       on 2000 off 2000 on 500
${CHARGING}                 on 1000 off 1000
${CHARGER_FAULT}            on 500 off 500
# Error-code pattern: a burst, a pause, N blinks, a pause
${ERROR_CODE_5}             10*(on 100 off 100) off 1000 5*(on 300 off 300) off 2000
${ERROR_CODE_3}             10*(on 100 off 100) off 1000 3*(on 300 off 300) off 2000

# Badge time to run for each check, in seconds: the pattern and the time it may take to start. Two
# cycles of a repeated pattern need up to three cycles of edges.
${ONE_SHOT_TIME}            1.5
${CHARGING_TIME}            7
${CHARGER_FAULT_TIME}       0.5
${ERROR_CODE_5_TIME}        25
${ERROR_CODE_3_TIME}        21
# Badge time during which LED-2 must not change
${QUIET_TIME}               2
# Badge time for LED-2 to follow a state change that the log already shows
${LED_UPDATE_TIME}          0.1
# Press held between the long and the extra-long press thresholds (1 s and 5 s), and past the
# discarded press threshold (3 s)
${LONG_PRESS}               1.5
${DISCARDED_PRESS}          4
# The charger blinks its status output at 1 Hz for this long
${FAULT_TIME}               6

# Fault injection: the faulty module, as in system/fault/fault_handling.robot, and the log line of
# the fatal error handler before it reboots (reason 19, a data access fault)
${FAULTY_MODULE}            nfc
${FATAL_ERROR_RECORDED}     Fatal error 19 recorded: rebooting


*** Test Cases ***
Application Start Shows Three Short Flashes
    [Tags]    verifies:SW-11    verifies:FR-07
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    LED Should Show Pattern    LED-2    ${APPLICATION_START}    ${ONE_SHOT_TIME}
    LED Should Stay Off    LED-2    ${QUIET_TIME}

Charge In Progress Blinks LED-2 Once A Second
    [Tags]    verifies:SW-11    verifies:FR-07
    Connect USB Power
    Start Charging
    Power Up The Badge
    Log Should Show    Charge: charging
    LED Should Show Pattern    LED-2    ${CHARGING}    ${CHARGING_TIME}    cycles=2

Complete Charge Keeps LED-2 Lit
    [Tags]    verifies:SW-11    verifies:FR-07
    Connect USB Power
    Power Up The Badge
    Log Should Show    Charge: complete
    Let The Badge Run    ${LED_UPDATE_TIME}
    LED Should Stay On    LED-2    ${QUIET_TIME}

Charger Fault Blinks LED-2 Twice A Second
    [Tags]    verifies:SW-11    verifies:FR-07
    Connect USB Power
    Power Up The Badge
    Log Should Show    Charge: complete
    Make The Charger Report A Fault    ${FAULT_TIME}
    Log Should Show    Charge: fault
    LED Should Show Pattern    LED-2    ${CHARGER_FAULT}    ${CHARGER_FAULT_TIME}    cycles=3

Held Button Lights LED-2 Between The Long And The Discarded Press
    [Documentation]    Released past the discarded press threshold, the press gives no gesture.
    [Tags]    verifies:SW-11
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    BOOT
    LED Should Show Pattern    LED-2    ${BUTTON_HELD}    ${DISCARDED_PRESS}
    Release Button    BOOT
    LED Should Stay Off    LED-2    ${QUIET_TIME}

Refused Gesture Shows Two Short Flashes
    [Documentation]    A long press switches BLE advertising, which this build cannot do.
    [Tags]    verifies:SW-11
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Press Button    BOOT    held=${LONG_PRESS}
    Log Should Show    Gesture refused: BLE advertising on or off
    LED Should Show Pattern    LED-2    ${REFUSED}    ${ONE_SHOT_TIME}

Accepted Gesture Shows Before System OFF
    [Documentation]    The extra-long press of USER on battery is accepted: LED-2 shows the held
    ...    button, then the accepted one-shot, and stays off while USER is held. The badge powers
    ...    off at the release.
    [Tags]    verifies:SW-11    verifies:FW-09    verifies:FW-10
    [Setup]    Prepare The Badge To Watch LED-2 Without Skipping The Time
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    USER
    Log Should Show    Gesture accepted: deep sleep
    LED Should Show Pattern    LED-2    ${HELD_THEN_ACCEPTED}    ${ONE_SHOT_TIME}
    LED Should Stay Off    LED-2    ${QUIET_TIME}
    Release Button    USER
    Log Should Show    Entering System OFF
    Badge Should Be In System OFF
    LED Should Stay Off    LED-2    ${LED_UPDATE_TIME}

Quarantined Module Shows Its Error Code
    [Documentation]    The NFC content service faults at three boots in a row: the fourth boot
    ...    runs degraded without it, and LED-2 shows its error code, 5.
    [Tags]    verifies:FW-08    verifies:SW-11
    Make A Module Fault    ${FAULTY_MODULE}
    Power Up The Badge
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    Module ${FAULTY_MODULE} quarantined: 3 faults
    Log Should Show    State: Init -> Run.Battery
    LED Should Show Pattern    LED-2    ${ERROR_CODE_5}    ${ERROR_CODE_5_TIME}    cycles=2

Faults That No Module Caused Show Error Code 3
    [Documentation]    The application faults at three boots in a row: the fourth boot stays in
    ...    Error, and LED-2 shows the error code of the faults that no module caused, 3.
    [Tags]    verifies:FW-08    verifies:SW-11
    Make A Module Fault    application
    Power Up The Badge
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Log Should Show    ${FATAL_ERROR_RECORDED}
    Pause The Badge At The Log Line    ${FATAL_ERROR_RECORDED}
    Stop Injecting Faults
    Resume The Badge
    Log Should Show    State: Init -> Error
    LED Should Show Pattern    LED-2    ${ERROR_CODE_3}    ${ERROR_CODE_3_TIME}    cycles=2


*** Keywords ***
Prepare The Badge To Watch LED-2
    [Documentation]    The badge prepared, the time skipping ahead while it sleeps, and LED-2
    ...    watched from power-up.
    Prepare The Badge
    Skip The Time While The Badge Sleeps
    Watch LED    LED-2

Prepare The Badge To Watch LED-2 Without Skipping The Time
    [Documentation]    The badge prepared and LED-2 watched from power-up, without skipping the
    ...    time while the badge sleeps: for a test that goes on after System OFF, where the time
    ...    would skip to the reset by the watchdog, which Renode keeps counting.
    Prepare The Badge
    Watch LED    LED-2
