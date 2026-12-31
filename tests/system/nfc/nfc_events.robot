# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The RF field events of the application: the field of a reader pulses NFC_INT (GPO of the tag), the
NFC content service publishes an event, and LED-2 shows the NFC one-shot of the LED indication
scheme (docs/led_indication_scheme.md). A burst of fields closer than the quiet time of the service
gives one event. The service retries its tag operations while a reader keeps the RF interface busy.

The badge runs on battery, without BLE and without a charge: nothing hides the NFC one-shot, of
priority 8. The tests move the reader once the start one-shot of the application is over.

Run on Renode with scripts/run_renode_tests.sh, or by hand from the repository root:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/nfc/nfc_events.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
# Logged when the NFC content service has checked the tag at start-up: a factory tag, and no
# ST25DV password in the provisioning data of the board
${NFC_SERVICE_STARTED}      tag not configured
# The same line, with the uptime of the log: hours, minutes, seconds, milliseconds
${NFC_SERVICE_STARTED_AT}
...                         \\[(\\d+):(\\d+):(\\d+)\\.(\\d+),\\d+\\] <wrn> nfc: .*tag not configured
# Logged for each published RF field event
${RF_FIELD_DETECTED}        RF field detected
# Logged when the start-up check of the tag ends on a busy RF interface
${CHECK_REFUSED}            Tag configuration not checked

# The NFC one-shot of LED-2 (syntax in tests/system/resources/led_pattern.py): 5 x (50 ms ON,
# 50 ms OFF), written without its final off step
${NFC_ONE_SHOT}             4*(on 50 off 50) on 50
# Three one-shots, 1.5 s apart: 1050 ms off after the last lit step of each
${THREE_NFC_ONE_SHOTS}      2*(4*(on 50 off 50) on 50 off 1050) 4*(on 50 off 50) on 50

# Badge time, in seconds, for the start one-shot of the application and the crypto activity at the
# entry into Run to end, after the start-up check of the tag
${START_TIME}               2
# Field of a reader held for this long at each pass
${FIELD_HELD}               0.1
# Passes of a burst, closer than the quiet time of the service (1 s)
${BURST_PASSES}             3
${BURST_INTERVAL}           0.3
# Passes farther apart than the quiet time
${SEPARATE_PASSES}          3
${SEPARATE_INTERVAL}        1.5
# Badge time run after the passes: the last one-shot and the quiet time of the service
${AFTER_PASSES_TIME}        1.5
# The reader keeps the tag busy from power-up for this long, in seconds of badge time: the start-up
# check of the tag, queued in Init a few milliseconds after power-up, is retrying by then, and its
# retry time (1 s) is not over. Not counted from a log line: the log is printed up to 1 s late
${HOLD_FROM_POWER_UP}       0.5
# The uptime of the log starts after the power-up, by less than this, in milliseconds
${UPTIME_OFFSET_MS}         50


*** Test Cases ***
Reader Field Shows The NFC One-Shot On LED-2
    [Tags]    verifies:FR-06    verifies:SW-08
    Power Up The Badge And Let It Start
    Watch LED    LED-2
    Move An NFC Reader Past The Badge    held=${FIELD_HELD}
    LED Should Show Only Pattern    LED-2    ${NFC_ONE_SHOT}    ${AFTER_PASSES_TIME}
    NFC Interrupt Should Have Pulsed    1
    Log Should Show    ${RF_FIELD_DETECTED}

Burst Of Reader Fields Shows One One-Shot
    [Documentation]    Every pulse of the burst reaches the firmware; the quiet time of the
    ...    service merges them into one event.
    [Tags]    verifies:FR-06    verifies:SW-08
    Power Up The Badge And Let It Start
    Watch LED    LED-2
    Move An NFC Reader Past The Badge
    ...    times=${BURST_PASSES}    interval=${BURST_INTERVAL}    held=${FIELD_HELD}
    LED Should Show Only Pattern    LED-2    ${NFC_ONE_SHOT}    ${AFTER_PASSES_TIME}
    NFC Interrupt Should Have Pulsed    ${BURST_PASSES}

Separate Reader Fields Show One One-Shot Each
    [Documentation]    Each pulse on NFC_INT gives its event: none is lost between the tag and
    ...    the firmware.
    [Tags]    verifies:FR-06    verifies:SW-08
    Power Up The Badge And Let It Start
    Watch LED    LED-2
    Move An NFC Reader Past The Badge
    ...    times=${SEPARATE_PASSES}    interval=${SEPARATE_INTERVAL}    held=${FIELD_HELD}
    LED Should Show Only Pattern    LED-2    ${THREE_NFC_ONE_SHOTS}    ${AFTER_PASSES_TIME}
    NFC Interrupt Should Have Pulsed    ${SEPARATE_PASSES}

Start-Up Check Waits For A Reader That Holds The Tag
    [Documentation]    A reader keeps the RF interface busy from power-up: the start-up check of
    ...    the tag, already running when the reader releases it, retries and ends afterwards,
    ...    instead of giving up.
    [Tags]    verifies:SW-08
    Make The NFC Reader Hold The Tag
    Power Up The Badge
    Let The Badge Run    ${HOLD_FROM_POWER_UP}
    Make The NFC Reader Release The Tag
    ${checked_ms}=    Log Time Of The Line    ${NFC_SERVICE_STARTED_AT}
    ${hold_ms}=    Evaluate    float($HOLD_FROM_POWER_UP) * 1000 - int($UPTIME_OFFSET_MS)
    Should Be True    ${checked_ms} >= ${hold_ms}
    ...    The start-up check ended at ${checked_ms} ms, while the reader held the tag
    Log Should Not Show    ${CHECK_REFUSED}    ${START_TIME}


*** Keywords ***
Power Up The Badge And Let It Start
    [Documentation]    The badge powered up, the tag checked by the NFC content service, and the
    ...    start one-shot of LED-2 over.
    Power Up The Badge
    Log Should Show    ${NFC_SERVICE_STARTED}
    Let The Badge Run    ${START_TIME}

Log Time Of The Line
    [Documentation]    Waits for the next log line that matches the regular expression, whose
    ...    groups are the hours, minutes, seconds and milliseconds of its uptime, and returns that
    ...    uptime in milliseconds.
    [Arguments]    ${pattern}
    ${hours}    ${minutes}    ${seconds}    ${milliseconds}=    Log Line Values    ${pattern}
    ${uptime_s}=    Evaluate    (int($hours) * 60 + int($minutes)) * 60 + int($seconds)
    ${uptime_ms}=    Evaluate    $uptime_s * 1000 + int($milliseconds)
    RETURN    ${uptime_ms}
