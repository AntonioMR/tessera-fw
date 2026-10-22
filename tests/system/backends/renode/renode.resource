# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Renode backend of the system-test keywords (see badge.resource).
...
...                 The badge is the Tessera Renode platform (renode/), running an application
...                 image built without bootloaders. Each test creates the machine with an erased
...                 flash state of its own. Run with renode-test, which provides RENODEKEYWORDS.
...                 Another image: --variable APPLICATION_ELF:<absolute path>
Library             OperatingSystem
Resource            ${RENODEKEYWORDS}


*** Variables ***
${APPLICATION_ELF}          ${CURDIR}/../../../../build/renode/zephyr/zephyr.elf
${RENODE_PLATFORM}          ${CURDIR}/../../../../renode
${STATE_ROOT}               ${OUTPUT DIR}/flash-state
${LOG_TIMEOUT}              10
${HARDWARE_REVISION_STRAPS}    3


*** Keywords ***
Start The Test Bench
    Setup

Stop The Test Bench
    Teardown

Prepare The Badge
    [Documentation]    Creates the machine with the application programmed and a private,
    ...    erased flash state. The emulation is not started: the badge is powered off.
    Reset Emulation
    # Monitor paths cannot hold spaces
    ${test_directory}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${state_directory}=    Set Variable    ${STATE_ROOT}/${test_directory}
    Remove Directory    ${state_directory}    recursive=True
    Execute Command    $bin=@${APPLICATION_ELF}
    Execute Command    $state_directory=@${state_directory}
    Execute Command    include @${RENODE_PLATFORM}/tessera_application.resc
    Create Terminal Tester    sysbus.uart0    timeout=${LOG_TIMEOUT}

Release The Badge
    Test Teardown

Set Hardware Revision Straps
    [Documentation]    Drives the HW_VER[2:0] straps of the board model: HW_VER_0 is bit 0.
    [Arguments]    ${revision}
    FOR    ${bit}    IN RANGE    ${HARDWARE_REVISION_STRAPS}
        ${level}=    Evaluate    "asserted" if (${revision} >> ${bit}) & 1 else "released"
        Execute Command    board_input "hardware_version_${bit}" "${level}"
    END

Power Up The Badge
    Start Emulation

Log Should Show
    [Documentation]    Waits for the next log line that contains the text, on the console UART.
    [Arguments]    ${text}
    Wait For Line On Uart    ${text}
