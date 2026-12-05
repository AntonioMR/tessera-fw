# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Start-up of the application: Init runs the self-test and leaves for Run or Error. The checks
read the log of the debug image.

Run on Renode from the repository root, after building the debug application without
bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/boot/application_start.robot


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
# Virtual time within which a device fault would be reported: the STSAFE-A120 driver gives up an
# identification after about 1 s of retries
${DEVICE_FAULT_TIME}        3


*** Test Cases ***
Application Starts On Battery
    [Tags]    smoke
    Power Up The Badge
    Log Should Show    Hardware revision 0
    Log Should Show    State: Init
    Log Should Show    State: Init -> Run.Battery

Application Starts Without Device Faults
    [Documentation]    The drivers find the NFC tag and the secure element of the board at
    ...    start-up: the ST25DV is identified and checked by the NFC content service, and the
    ...    STSAFE-A120 is identified when the Password service first reads it. No service reports
    ...    a fault: a missing or silent device gives an error code within about 1 s.
    [Tags]    verifies:SW-08    verifies:SW-09
    Power Up The Badge
    Log Should Show    ST25DV with 8192 bytes of user memory
    Log Should Show    ${NFC_SERVICE_STARTED}
    Log Should Not Show    Error code    ${DEVICE_FAULT_TIME}

Board Of Another Revision Leads To Error
    [Tags]    verifies:FW-14    virtual-only
    Set Hardware Revision Straps    1
    Power Up The Badge
    Log Should Show    Hardware revision 1, image built for revision 0
    Log Should Show    State: Init -> Error
