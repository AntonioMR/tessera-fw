# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The vectors of the ST25DV (tests/vectors/st25dv/) against the Renode model of the tag, through
the TWIM model and the I2C and GPIO drivers of Zephyr: the vector suite
tests/drivers/nfc/st25dv/vectors/ built for the board. The same suite runs against the emulator on
native_sim (Twister), and against the tag on a prototype.

Run on Renode from the repository root, after building the test image:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode-st25dv-vectors
    ...    tests/drivers/nfc/st25dv/vectors
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/nfc/st25dv_vectors.robot


*** Settings ***
Metadata            Test image    tests/drivers/nfc/st25dv/vectors
Metadata            Test image build    build/renode-st25dv-vectors
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With A Test Image    ${ST25DV_VECTORS_IMAGE}
Test Teardown       Release The Badge

Test Tags           test-image    virtual-only


*** Variables ***
${ST25DV_VECTORS_IMAGE}     ${CURDIR}/../../../build/renode-st25dv-vectors/zephyr/zephyr.elf
# Virtual time of the vectors (write cycles and boot times: well under 1 s), with a margin
${VECTORS_TIME}             10


*** Test Cases ***
ST25DV Model Passes The Device Vectors
    Power Up The Badge
    ${outcome}=    Log Line Values    PROJECT EXECUTION (SUCCESSFUL|FAILED)    ${VECTORS_TIME}
    Should Be Equal    ${outcome}[0]    SUCCESSFUL    A vector failed: see the console log
