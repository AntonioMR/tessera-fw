# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Stack of the Crypto queue on the badge target (stack sizing rule: peak measured on the target
plus a 30 % margin). The integration tests of the crypto service, built for the board with the
STSAFE-A120 emulator on an emulated I2C bus, run every operation of the secure element on the
queue and then report its peak stack use. The emulator runs inside each I2C transfer, on the same
stack, so the figure is an upper bound of the use on the badge.

Run on Renode from the repository root, after building the test image:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode-crypto-stack
    ...    tests/lib/services/crypto/integration
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/crypto/crypto_queue_stack.robot


*** Settings ***
Metadata            Test image    tests/lib/services/crypto/integration
Metadata            Test image build    build/renode-crypto-stack
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With A Test Image    ${CRYPTO_TEST_IMAGE}
Test Teardown       Release The Badge

Test Tags           test-image


*** Variables ***
${CRYPTO_TEST_IMAGE}    ${CURDIR}/../../../build/renode-crypto-stack/zephyr/zephyr.elf
# Virtual time of the whole integration suite (15 to 30 s measured), with a margin, within the
# time limit of each test of scripts/run_renode_tests.sh (240 s)
${CRYPTO_TESTS_TIME}    90
# Margin of the stack sizes over the measured peak
${STACK_MARGIN}         1.3


*** Test Cases ***
Crypto Queue Stack Keeps Its Margin
    [Tags]    verifies:FW-21    virtual-only
    Power Up The Badge
    ${used}    ${size}=    Log Line Values    Crypto queue stack: (\\d+) of (\\d+) bytes used
    ...    ${CRYPTO_TESTS_TIME}
    Log    Crypto queue stack: ${used} of ${size} bytes used    console=True
    Log Should Show    PROJECT EXECUTION SUCCESSFUL
    Should Be True    ${used} * ${STACK_MARGIN} <= ${size}
    ...    The Crypto queue uses ${used} of ${size} bytes: less than a 30 % margin
