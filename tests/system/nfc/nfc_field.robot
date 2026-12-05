# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The RF side of the ST25DV while the application runs: an NFC reader near the badge, its field on
the interrupt line NFC_INT (GPO of the tag), and blocks written and read by the reader. The
application keeps the tag in low power down (NFC_LOW_PWR high) between its accesses, as in its
idle state.

Run on Renode from the repository root, after building the debug application without
bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/nfc/nfc_field.robot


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
# Last block of the 512-byte tag content (4-byte RF blocks)
${LAST_BLOCK_OFFSET}        0x1FC


*** Test Cases ***
Reader Field Is Signalled On The NFC Interrupt Line
    [Documentation]    The tag pulses NFC_INT when the field of a reader appears, also in low
    ...    power down: the field powers it. It does not signal the field going away without
    ...    VCC, which low power down removes.
    Power Up The Badge
    Log Should Show    ${NFC_SERVICE_STARTED}
    Bring An NFC Reader Near The Badge
    NFC Interrupt Should Have Pulsed    1
    Take The NFC Reader Away
    NFC Interrupt Should Have Pulsed    1

Reader Reads The Blocks It Writes
    [Documentation]    The user memory of a factory tag is open to RF writes: a block written by
    ...    the reader reads back, and the write is not signalled (RF_WRITE disabled in GPO1).
    Power Up The Badge
    Log Should Show    ${NFC_SERVICE_STARTED}
    Bring An NFC Reader Near The Badge
    Write The Tag Over NFC    ${LAST_BLOCK_OFFSET}    5A A5 C3 3C
    ${data}=    Read The Tag Over NFC    ${LAST_BLOCK_OFFSET}    4
    Should Be Equal    ${data}    5A A5 C3 3C
    NFC Interrupt Should Have Pulsed    1
    Take The NFC Reader Away
