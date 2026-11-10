# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Comments ***
Self-test of the Tessera Renode platform: board wiring, peripheral models and flash state files.
It checks the platform, not the firmware: the pins and registers are driven from the monitor,
and the application only has to boot.

Run from the repository root, after building the application without bootloaders:
    west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
    mkdir -p build/renode-tests && cd build/renode-tests
    renode-test ../../renode/tests/tessera_platform.robot
The results go to the current directory: the portable renode-test launcher overrides -r.
Another image: --variable APPLICATION_ELF:<absolute path>


*** Settings ***
Library             OperatingSystem
Resource            ${RENODEKEYWORDS}

Suite Setup         Setup
Suite Teardown      Teardown
Test Setup          Reset Emulation
Test Teardown       Test Teardown

Test Tags           virtual-only


*** Variables ***
${APPLICATION_ELF}          ${CURDIR}/../../build/renode/zephyr/zephyr.elf
${STATE_ROOT}               ${OUTPUT DIR}/flash-state
${BOOT_BANNER}              Booting nRF Connect SDK

# nRF52840 registers
${GPIO0_OUT_SET}            0x50000508
${GPIO0_OUT_CLEAR}          0x5000050C
${GPIO0_IN}                 0x50000510
${GPIO0_DIR_SET}            0x50000518
${POWER_EVENTS_USBDETECTED}    0x4000011C
${POWER_EVENTS_USBREMOVED}     0x40000120
${POWER_EVENTS_USBPWRRDY}      0x40000124
${POWER_INTENSET}           0x40000304
${POWER_USBREGSTATUS}       0x40000438
${POWER_GPREGRET}           0x4000051C
${NVMC_CONFIG}              0x4001E504
${NVMC_ERASEPAGE}           0x4001E508
${NVIC_ISPR0}               0xE000E200
${USBD_EVENTCAUSE}          0x40027400
${USBD_ENABLE}              0x40027500
${USBD_EVENTCAUSE_READY}    0x800
${UICR_PSELRESET0}          0x10001200
${UICR_PSELRESET1}          0x10001204
${UICR_NFCPINS}             0x1000120C

# Board pins (P0.x)
${SYS_LED_PIN}              23
${USB_LED_PIN}              19
${BOOT_BUTTON_PIN}          25
${CHARGER_STATUS_PIN}       4
${CHARGER_POWER_GOOD_PIN}   13
${RESET_PIN}                18

# A page of the storage partition, never written by the image loader
${STORAGE_PAGE}             0x000F8000


*** Test Cases ***
Application Boots And Programs The UICR
    [Tags]    smoke
    Create Tessera Machine
    Start Emulation
    Wait For Line On Uart    ${BOOT_BANNER}
    # nfct-pins-as-gpios and gpio-as-nreset in the board devicetree
    Register Should Be    ${UICR_NFCPINS}    0xFFFFFFFE
    Register Should Be    ${UICR_PSELRESET0}    ${RESET_PIN}
    Register Should Be    ${UICR_PSELRESET1}    ${RESET_PIN}

LEDs Follow Their GPIO Outputs
    [Tags]    smoke
    Create Tessera Machine
    LED Should Follow Pin    sys_led    ${SYS_LED_PIN}
    LED Should Follow Pin    usb_led    ${USB_LED_PIN}

Inputs Read Their Idle Levels
    Create Tessera Machine
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    1
    Input Pin Should Be    ${CHARGER_STATUS_PIN}    1
    Input Pin Should Be    ${CHARGER_POWER_GOOD_PIN}    1
    Input Pin Should Be    29    0
    Input Pin Should Be    28    0
    Input Pin Should Be    30    0

Pressed BOOT Button Reads Low
    [Tags]    smoke
    Create Tessera Machine
    Execute Command    board_input "boot_button" "asserted"
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    0
    Execute Command    board_input "boot_button" "released"
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    1

Hardware Version Straps Can Be Set
    Create Tessera Machine
    Execute Command    board_input "hardware_version_1" "asserted"
    Run Emulation Briefly
    Input Pin Should Be    29    0
    Input Pin Should Be    28    1
    Input Pin Should Be    30    0

External Inputs Keep Their Level Across A Reset
    Create Tessera Machine
    Execute Command    board_input "boot_button" "asserted"
    Execute Command    runMacro $usb_connect
    Execute Command    runMacro $charger_charging
    Execute Command    machine Reset
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    0
    Input Pin Should Be    ${CHARGER_STATUS_PIN}    0
    Input Pin Should Be    ${CHARGER_POWER_GOOD_PIN}    0
    Register Should Be    ${POWER_USBREGSTATUS}    3

USB Connection Raises The VBUS Events
    [Tags]    smoke
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${POWER_INTENSET} 0x80
    Execute Command    runMacro $usb_connect
    Register Should Be    ${POWER_USBREGSTATUS}    3
    Register Should Be    ${POWER_EVENTS_USBDETECTED}    1
    Bit Should Be    ${NVIC_ISPR0}    0    1
    Input Pin Should Be After Run    ${CHARGER_POWER_GOOD_PIN}    0
    Execute Command    runMacro $usb_disconnect
    Register Should Be    ${POWER_USBREGSTATUS}    0
    Register Should Be    ${POWER_EVENTS_USBREMOVED}    1
    Input Pin Should Be After Run    ${CHARGER_POWER_GOOD_PIN}    1

Reset With USB Connected Raises The VBUS Events
    [Documentation]    As on the SoC, the firmware sees a cable that was plugged in before the
    ...    reset.
    Create Tessera Machine
    Execute Command    runMacro $usb_connect
    Execute Command    sysbus WriteDoubleWord ${POWER_EVENTS_USBDETECTED} 0
    Execute Command    sysbus WriteDoubleWord ${POWER_EVENTS_USBPWRRDY} 0
    Execute Command    machine Reset
    Register Should Be    ${POWER_EVENTS_USBDETECTED}    1
    Register Should Be    ${POWER_EVENTS_USBPWRRDY}    1

USBD Ends The Enable Wait Of The Zephyr Driver
    [Documentation]    The driver writes READY to EVENTCAUSE, enables the USBD, then waits for
    ...    READY with the interrupts locked. Without READY the firmware hangs.
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${USBD_EVENTCAUSE} ${USBD_EVENTCAUSE_READY}
    Execute Command    sysbus WriteDoubleWord ${USBD_ENABLE} 1
    Register Should Be    ${USBD_EVENTCAUSE}    ${USBD_EVENTCAUSE_READY}

General Purpose Retention Register Survives A Reset
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Execute Command    machine Reset
    Register Should Be    ${POWER_GPREGRET}    0x5A

Page Erase Needs Erase Enable
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${STORAGE_PAGE} 0x12345678
    Execute Command    sysbus WriteDoubleWord ${NVMC_ERASEPAGE} ${STORAGE_PAGE}
    Register Should Be    ${STORAGE_PAGE}    0x12345678
    Execute Command    sysbus WriteDoubleWord ${NVMC_CONFIG} 2
    Execute Command    sysbus WriteDoubleWord ${NVMC_ERASEPAGE} ${STORAGE_PAGE}
    Execute Command    sysbus WriteDoubleWord ${NVMC_CONFIG} 0
    Register Should Be    ${STORAGE_PAGE}    0xFFFFFFFF

Data Partition Writes Only Clear Bits
    [Documentation]    The settings and provision data partitions behave as flash: a write
    ...    stores the old content AND the written value, and only an erase sets bits.
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${STORAGE_PAGE} 0x50FAFFFF
    Execute Command    sysbus WriteDoubleWord ${STORAGE_PAGE} 0xFFFF0000
    Register Should Be    ${STORAGE_PAGE}    0x50FA0000
    Execute Command    sysbus WriteWord ${STORAGE_PAGE} 0x1234
    Register Should Be    ${STORAGE_PAGE}    0x50FA0000
    Execute Command    sysbus WriteDoubleWord ${NVMC_CONFIG} 2
    Execute Command    sysbus WriteDoubleWord ${NVMC_ERASEPAGE} ${STORAGE_PAGE}
    Execute Command    sysbus WriteDoubleWord ${NVMC_CONFIG} 0
    Register Should Be    ${STORAGE_PAGE}    0xFFFFFFFF

Flash Content Persists Between Sessions
    [Tags]    smoke
    Create Tessera Machine
    Register Should Be    ${STORAGE_PAGE}    0xFFFFFFFF
    Execute Command    sysbus WriteDoubleWord ${STORAGE_PAGE} 0xCAFEF00D
    Execute Command    runMacro $save_flash_state
    Reset Emulation
    Create Tessera Machine    keep_state=True
    Register Should Be    ${STORAGE_PAGE}    0xCAFEF00D
    Start Emulation
    Wait For Line On Uart    ${BOOT_BANNER}


*** Keywords ***
Create Tessera Machine
    [Documentation]    Creates the machine with the application programmed. The flash state
    ...    directory is private to the test and starts erased unless keep_state is set.
    [Arguments]    ${keep_state}=False
    # Monitor paths cannot hold spaces
    ${test_directory}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${state_directory}=    Set Variable    ${STATE_ROOT}/${test_directory}
    IF    not ${keep_state}
        Remove Directory    ${state_directory}    recursive=True
    END
    Execute Command    $bin=@${APPLICATION_ELF}
    Execute Command    $state_directory=@${state_directory}
    Execute Command    include @${CURDIR}/../tessera_application.resc
    Create Terminal Tester    sysbus.uart0

Run Emulation Briefly
    [Documentation]    Input changes from the monitor take effect at the next synchronisation
    ...    point of the emulation.
    Execute Command    emulation RunFor "0.001"

Read Register
    [Arguments]    ${address}
    ${value}=    Execute Command    sysbus ReadDoubleWord ${address}
    ${value}=    Convert To Integer    ${value.strip()}
    RETURN    ${value}

Register Should Be
    [Arguments]    ${address}    ${expected}
    ${value}=    Read Register    ${address}
    Should Be Equal As Integers    ${value}    ${expected}    register ${address}

Bit Should Be
    [Arguments]    ${address}    ${bit}    ${expected}
    ${value}=    Read Register    ${address}
    ${level}=    Evaluate    (${value} >> ${bit}) & 1
    Should Be Equal As Integers    ${level}    ${expected}    bit ${bit} of ${address}

Input Pin Should Be
    [Arguments]    ${pin}    ${expected}
    Bit Should Be    ${GPIO0_IN}    ${pin}    ${expected}

Input Pin Should Be After Run
    [Arguments]    ${pin}    ${expected}
    Run Emulation Briefly
    Input Pin Should Be    ${pin}    ${expected}

LED Should Follow Pin
    [Arguments]    ${led}    ${pin}
    ${mask}=    Evaluate    hex(1 << ${pin})
    Execute Command    sysbus WriteDoubleWord ${GPIO0_DIR_SET} ${mask}
    Execute Command    sysbus WriteDoubleWord ${GPIO0_OUT_SET} ${mask}
    ${state}=    Execute Command    sysbus.gpio0.${led} State
    Should Be Equal    ${state.strip()}    True    ${led} with P0.${pin} high
    Execute Command    sysbus WriteDoubleWord ${GPIO0_OUT_CLEAR} ${mask}
    ${state}=    Execute Command    sysbus.gpio0.${led} State
    Should Be Equal    ${state.strip()}    False    ${led} with P0.${pin} low
