# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Stack of the Token queue on the badge target (stack sizing rule: peak measured on the target plus
a 30 % margin). The integration tests of the token service, built for the board with the
STSAFE-A120 emulator on an emulated I2C bus, run every command of the OpenPGP card on the queue,
with its local cryptography (the ECDH and the wrapping of the decryption key) and the factory
reset, and then report its peak stack use. The operations of the secure element run on the Crypto
queue, whose stack tests/system/crypto/ measures.

Run on Renode from the repository root, after building the test image:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode-token-stack
    ...    tests/lib/services/token/integration
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/token/token_queue_stack.robot


*** Settings ***
Metadata            Test image    tests/lib/services/token/integration
Metadata            Test image build    build/renode-token-stack
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With A Test Image    ${TOKEN_TEST_IMAGE}
Test Teardown       Release The Badge

Test Tags           test-image


*** Variables ***
${TOKEN_TEST_IMAGE}         ${CURDIR}/../../../build/renode-token-stack/zephyr/zephyr.elf
# Virtual time of the whole integration suite (45 s on native_sim), with a margin.
${TOKEN_TESTS_TIME}         300
# Margin of the stack sizes over the measured peak
${STACK_MARGIN}             1.3


*** Test Cases ***
Token Queue Stack Keeps Its Margin
    [Tags]    verifies:FW-21    virtual-only
    Skip The Time While The Badge Sleeps
    Power Up The Badge
    ${used}    ${size}=    Log Line Values    Token queue stack: (\\d+) of (\\d+) bytes used
    ...    ${TOKEN_TESTS_TIME}
    Log    Token queue stack: ${used} of ${size} bytes used    console=True
    Log Should Show    PROJECT EXECUTION SUCCESSFUL
    Should Be True    ${used} * ${STACK_MARGIN} <= ${size}
    ...    The Token queue uses ${used} of ${size} bytes: less than a 30 % margin
