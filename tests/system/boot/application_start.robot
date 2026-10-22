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


*** Test Cases ***
Application Starts On Battery
    [Tags]    smoke
    Power Up The Badge
    Log Should Show    Hardware revision 0
    Log Should Show    State: Init
    Log Should Show    State: Init -> Run.Battery

Board Of Another Revision Leads To Error
    [Tags]    verifies:FW-14    virtual-only
    Set Hardware Revision Straps    1
    Power Up The Badge
    Log Should Show    Hardware revision 1, image built for revision 0
    Log Should Show    State: Init -> Error
