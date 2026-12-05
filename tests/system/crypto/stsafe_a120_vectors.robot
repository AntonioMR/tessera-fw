# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
The vectors of the STSAFE-A120 (tests/vectors/stsafe_a120/) against the Renode model of the
secure element, through the TWIM model and the I2C and GPIO drivers of Zephyr: the vector suite
tests/drivers/crypto/stsafe_a120/vectors/ built for the board. The same suite runs against the
emulator on native_sim (Twister), and against the secure element on a prototype.

Run on Renode from the repository root, after building the test image:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode-stsafe-a120-vectors
    ...    tests/drivers/crypto/stsafe_a120/vectors
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/crypto/stsafe_a120_vectors.robot


*** Settings ***
Metadata            Test image    tests/drivers/crypto/stsafe_a120/vectors
Metadata            Test image build    build/renode-stsafe-a120-vectors
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With A Test Image    ${STSAFE_A120_VECTORS_IMAGE}
Test Teardown       Release The Badge

Test Tags           test-image    virtual-only


*** Variables ***
${STSAFE_A120_VECTORS_IMAGE}    ${CURDIR}/../../../build/renode-stsafe-a120-vectors/zephyr/zephyr.elf
# Virtual time of the vectors (resets, processing and discharge times: under 1 s), with a margin
${VECTORS_TIME}                 10


*** Test Cases ***
STSAFE-A120 Model Passes The Device Vectors
    Power Up The Badge
    ${outcome}=    Log Line Values    PROJECT EXECUTION (SUCCESSFUL|FAILED)    ${VECTORS_TIME}
    Should Be Equal    ${outcome}[0]    SUCCESSFUL    A vector failed: see the console log
