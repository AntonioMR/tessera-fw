# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Keywords of the system tests, the only resource the suites import.
...
...                 The keywords drive the badge through its interfaces, so a suite runs
...                 unchanged on every backend. The backend is selected with
...                 --variable BACKEND:<name> (default renode) and implements, in
...                 tests/system/backends/<name>/<name>.resource:
...
...                 - Start The Test Bench, Stop The Test Bench: suite setup and teardown
...                 - Prepare The Badge, Release The Badge: test setup and teardown, the badge
...                 powered off in between
...                 - Set Hardware Revision Straps: revision read by the firmware, set before
...                 power-up
...                 - Power Up The Badge
...                 - Log Should Show: a line of the debug image log, in order
Resource            ../backends/${BACKEND}/${BACKEND}.resource


*** Variables ***
${BACKEND}          renode
