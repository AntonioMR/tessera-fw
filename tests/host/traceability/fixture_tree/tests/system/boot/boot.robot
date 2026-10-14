*** Settings ***
Documentation     Fixture suite for the traceability script tests.

*** Test Cases ***
Unsigned Application Is Not Started
    [Tags]    verifies:FR-03    smoke
    Fail    Deliberate failure

Recovery Without Application
    [Tags]    verifies:FR-04    disabled
    No Operation

Test Without Requirement
    No Operation
