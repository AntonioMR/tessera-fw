# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Stack of the Security key queue on the badge target (stack sizing rule: peak measured on the
target plus a 30 % margin). The integration tests of the security key service, built for the
board with the STSAFE-A120 emulator on an emulated I2C bus, run every CTAP command on the queue,
with its local cryptography, and then report its peak stack use. The operations of the secure
element run on the Crypto queue, whose stack tests/system/crypto/ measures. The tests wait for
the timers of the tokens and of the reset: the virtual time advances at once while the processor
sleeps (on Renode), which does not change the use of the stack.

Run on Renode from the repository root, after building the test image:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode-security-key-stack
    ...    tests/lib/services/security_key/integration
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../tests/system/security_key/security_key_queue_stack.robot


*** Settings ***
Metadata            Test image    tests/lib/services/security_key/integration
Metadata            Test image build    build/renode-security-key-stack
Resource            ../resources/badge.resource

Suite Setup         Start The Test Bench
Suite Teardown      Stop The Test Bench
Test Setup          Prepare The Badge With A Test Image    ${SECURITY_KEY_TEST_IMAGE}
Test Teardown       Release The Badge

Test Tags           test-image


*** Variables ***
${SECURITY_KEY_TEST_IMAGE}      ${CURDIR}/../../../build/renode-security-key-stack/zephyr/zephyr.elf
# Virtual time of the whole integration suite (150 s measured), with a margin. The test takes
# about 75 s of real time, within the time limit of each test of scripts/run_renode_tests.sh.
${SECURITY_KEY_TESTS_TIME}      300
# Margin of the stack sizes over the measured peak
${STACK_MARGIN}                 1.3


*** Test Cases ***
Security Key Queue Stack Keeps Its Margin
    [Tags]    verifies:FW-21    virtual-only
    Skip The Time While The Badge Sleeps
    Power Up The Badge
    ${used}    ${size}=    Log Line Values    Security key queue stack: (\\d+) of (\\d+) bytes used
    ...    ${SECURITY_KEY_TESTS_TIME}
    Log    Security key queue stack: ${used} of ${size} bytes used    console=True
    Log Should Show    PROJECT EXECUTION SUCCESSFUL
    Should Be True    ${used} * ${STACK_MARGIN} <= ${size}
    ...    The Security key queue uses ${used} of ${size} bytes: less than a 30 % margin
