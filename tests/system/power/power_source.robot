# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Power: the power source that the power service publishes from VBUS and the charger, the charge
state from the status output of the charger, the low-power state of the idle badge on battery,
and the wake-up sources armed before System OFF. The checks read the log of the debug image and
the state of the device models.

Run on Renode from the repository root, after building the debug application without
bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/power/power_source.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
# Badge time after the start-up: the secure element is switched off 1 s after its last use
${IDLE_TIME}            3
# Duration of the charger fault: three changes of its status output take 1 s
${FAULT_TIME}           3


*** Test Cases ***
Badge Starts On Battery Without The Cable
    Power Up The Badge
    Log Should Show    Power source: battery
    Log Should Show    State: Init -> Run.Battery

Badge Starts On USB Power With The Cable Plugged In
    Connect USB Power
    Power Up The Badge
    Log Should Show    Power source: USB
    Log Should Show    State: Init -> Run.UsbPowered

Power Source Follows The USB Cable
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Connect USB Power
    Log Should Show    Power source: USB
    Log Should Show    State: Run.Battery -> Run.UsbPowered
    Disconnect USB Power
    Log Should Show    Power source: battery
    Log Should Show    State: Run.UsbPowered -> Run.Battery

Charge State Follows The Charger
    [Tags]    verifies:FR-12
    Connect USB Power
    Start Charging
    Power Up The Badge
    Log Should Show    Charge: charging
    Finish Charging
    Log Should Show    Charge: complete
    Disconnect USB Power
    Log Should Show    Charge: none

Charger Fault Is Reported
    [Tags]    verifies:FR-12
    Connect USB Power
    Power Up The Badge
    Log Should Show    Charge: complete
    Make The Charger Report A Fault    ${FAULT_TIME}
    Log Should Show    Charge: fault

Idle Badge On Battery Keeps Its I2C Devices In Low Power
    [Tags]    verifies:NFR-03
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Let The Badge Run    ${IDLE_TIME}
    NFC Tag Should Be In Low Power Down
    Secure Element Should Be Powered Off

Deep Sleep Arms The Wake-Up Sources
    [Tags]    verifies:FW-10
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    Hold Button    USER
    Log Should Show    Deep sleep at the release of the button
    Release Button    USER
    Log Should Show    Entering System OFF
    Wake-Up Sources Should Be Armed For System OFF
