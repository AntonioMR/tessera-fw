# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
LED-3 USB Session: the LED of the token session, measured on the edges of LED-3. LED-3 lights
only while a host has the card of the token powered on, and the platform has no USB host: these
tests check that LED-3 stays off without a session, on battery and with USB power alone, as from a
charger. The session itself, the safe-eject wait and the pulses of the commands are checked over
USB/IP with pcscd (tests/usbip/test_token.py) and in the integration tests of the LED service.

Run on Renode with scripts/run_renode_tests.sh, or by hand from the repository root:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/led/led_usb_session.robot


*** Settings ***
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge
Test Teardown       Release The Badge

Test Tags           debug-image


*** Variables ***
# Badge time during which LED-3 must not change
${QUIET_TIME}       2


*** Test Cases ***
LED-3 Stays Off On Battery
    [Tags]    verifies:SW-11    verifies:FR-07
    Power Up The Badge
    Log Should Show    State: Init -> Run.Battery
    LED Should Stay Off    LED-3    ${QUIET_TIME}

LED-3 Stays Off With USB Power And No Host
    [Documentation]    With USB power the device goes on the bus (system/usb/usb_power.robot),
    ...    but no host configures it, so no token session opens: LED-3 stays off, as on a
    ...    charger.
    [Tags]    verifies:SW-11    verifies:FR-07
    Connect USB Power
    Power Up The Badge
    Log Should Show    State: Init -> Run.UsbPowered
    LED Should Stay Off    LED-3    ${QUIET_TIME}
