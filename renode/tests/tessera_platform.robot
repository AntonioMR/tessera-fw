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
${BOOT_BANNER}              Booting Tessera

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
${POWER_RESETREAS}          0x40000400
${APPROTECT_DISABLE}        0x40000558
${NVMC_CONFIG}              0x4001E504
${NVMC_ERASEPAGE}           0x4001E508
${NVIC_ISPR0}               0xE000E200
${USBD_EVENTCAUSE}          0x40027400
${USBD_ENABLE}              0x40027500
${USBD_EVENTCAUSE_READY}    0x800
${UICR_PSELRESET0}          0x10001200
${UICR_PSELRESET1}          0x10001204
${UICR_APPROTECT}           0x10001208
${UICR_NFCPINS}             0x1000120C
${FICR_CHIP_FAMILY}         0x10000130
${FICR_CHIP_REVISION}       0x10000134
# nRF52840 revision 3, build code Fx0
${CHIP_FAMILY_NRF52840}     0x8
${CHIP_REVISION_3}          0x5
${TWIM0_TASKS_STARTTX}      0x40003008
${TWIM0_EVENTS_STOPPED}     0x40003104
${TWIM0_SHORTS}             0x40003200
${TWIM0_ERRORSRC}           0x400034C4
${TWIM0_ENABLE}             0x40003500
${TWIM0_FREQUENCY}          0x40003524
${TWIM0_RXD_PTR}            0x40003534
${TWIM0_RXD_MAXCNT}         0x40003538
${TWIM0_RXD_AMOUNT}         0x4000353C
${TWIM0_TXD_PTR}            0x40003544
${TWIM0_TXD_MAXCNT}         0x40003548
${TWIM0_TXD_AMOUNT}         0x4000354C
${TWIM0_ADDRESS}            0x40003588
# LASTTX_STARTRX and LASTRX_STOP: write, repeated start, read, stop
${TWIM_SHORTS_WRITE_READ}   0x1080
${TWIM1_TASKS_STARTTX}      0x40004008
${TWIM1_TASKS_STOP}         0x40004014
${TWIM1_EVENTS_STOPPED}     0x40004104
${TWIM1_EVENTS_ERROR}       0x40004124
${TWIM1_SHORTS}             0x40004200
${TWIM1_INTENSET}           0x40004304
${TWIM1_ERRORSRC}           0x400044C4
${TWIM1_ENABLE}             0x40004500
${TWIM1_FREQUENCY}          0x40004524
${TWIM1_TXD_PTR}            0x40004544
${TWIM1_TXD_MAXCNT}         0x40004548
${TWIM1_TXD_AMOUNT}         0x4000454C
${TWIM1_ADDRESS}            0x40004588
${TWIM_ENABLED}             6
${TWIM_FREQUENCY_400K}      0x06400000
${TWIM_SHORT_LASTTX_STOP}   0x200
${TWIM_INT_STOPPED_ERROR}   0x202
${TWIM_ERRORSRC_ANACK}      2
${TWIM1_IRQ}                4
${UARTE1_TASKS_STARTRX}     0x40028000
${UARTE1_EVENTS_ENDRX}      0x40028110
${UARTE1_ENABLE}            0x40028500
${UARTE1_RXD_PTR}           0x40028534
${UARTE1_RXD_MAXCNT}        0x40028538
${UARTE1_RXD_AMOUNT}        0x4002853C
${UARTE_ENABLED}            8
${RAM_BUFFER}               0x20000000
${RAM_RECEIVE_BUFFER}       0x20000100
${WDT_TASKS_START}          0x40010000
${WDT_RUNSTATUS}            0x40010400
${WDT_CRV}                  0x40010504
${WDT_RR0}                  0x40010600
${WDT_RELOAD_VALUE}         0x6E524635
# CRV of a 0.25 s timeout, (CRV + 1) cycles of the 32.768 kHz clock, and of a 1 s timeout; a run
# just short of the 0.25 s timeout, and the run that then passes it by 200 µs
${WDT_SHORT_CRV}            0x1FFF
${WDT_LONG_CRV}             0x7FFF
${BEFORE_WDT_TIMEOUT}       0.2
${PAST_WDT_TIMEOUT}         0.0502
# RESETREAS bits
${RESETREAS_RESETPIN}       1
${RESETREAS_DOG}            2
# Control commands of the POWER model: the next reset is a pin reset, or a power-on reset
${PIN_RESET_COMMAND}        1
${POWER_ON_RESET_COMMAND}   2
# I2C address with no device on either bus
${ABSENT_I2C_ADDRESS}       0x30
# ST25DV: system area device select, address of its identification registers (bytes 00 14 in
# RAM order), the first identification bytes of the ST25DV64KC (MEM_SIZE FF 07, BLK_SIZE 03,
# IC_REF 51) and UID bytes 4 to 7 (serial 98, product code 53, ST 02, class E0)
${ST25DV_SYSTEM_AREA}       0x57
${ST25DV_IDENTIFICATION_ADDRESS}    0x1400
${ST25DV_IDENTIFICATION_START}      0x510307FF
${ST25DV_UID_END}           0xE0025398
${ST25DV_LOW_POWER_DOWN_PIN}    15
${ST25DV_GPO_PIN}           31
# STSAFE-A120: supply switch control (active low) and RESET (active low)
${STSAFE_SUPPLY_CONTROL_PIN}    17
${STSAFE_RESET_PIN}         8

# Board pins (P0.x)
${SYS_LED_PIN}              23
${USB_LED_PIN}              19
${BOOT_BUTTON_PIN}          25
${USER_BUTTON_PIN}          27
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

Start-Up Code Recognises The Chip Revision
    [Documentation]    Only on the chip revision 3 and later, the start-up code copies the debug
    ...    access protection of the UICR, here erased, to the APPROTECT register, which is 0
    ...    after a reset.
    [Tags]    smoke
    Create Tessera Machine
    Register Should Be    ${FICR_CHIP_FAMILY}    ${CHIP_FAMILY_NRF52840}
    Register Should Be    ${FICR_CHIP_REVISION}    ${CHIP_REVISION_3}
    Register Should Be    ${APPROTECT_DISABLE}    0
    Start Emulation
    Wait For Line On Uart    ${BOOT_BANNER}
    Register Should Be    ${UICR_APPROTECT}    0xFFFFFFFF
    Register Should Be    ${APPROTECT_DISABLE}    0xFFFFFFFF

LEDs Follow Their GPIO Outputs
    [Tags]    smoke
    Create Tessera Machine
    LED Should Follow Pin    sys_led    ${SYS_LED_PIN}
    LED Should Follow Pin    usb_led    ${USB_LED_PIN}

Inputs Read Their Idle Levels
    Create Tessera Machine
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    1
    Input Pin Should Be    ${USER_BUTTON_PIN}    1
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

Pressed USER Button Reads Low
    Create Tessera Machine
    Execute Command    board_input "user_button" "asserted"
    Run Emulation Briefly
    Input Pin Should Be    ${USER_BUTTON_PIN}    0
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    1
    Execute Command    board_input "user_button" "released"
    Run Emulation Briefly
    Input Pin Should Be    ${USER_BUTTON_PIN}    1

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
    Execute Command    board_input "user_button" "asserted"
    Execute Command    runMacro $usb_connect
    Execute Command    runMacro $charger_charging
    Execute Command    machine Reset
    Run Emulation Briefly
    Input Pin Should Be    ${BOOT_BUTTON_PIN}    0
    Input Pin Should Be    ${USER_BUTTON_PIN}    0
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

TWIM Reports An Address Without A Device
    [Documentation]    The TWIM model (EasyDMA) sends the address byte in the time of the bus,
    ...    then reports ANACK and holds the bus until STOP, as the Zephyr driver expects.
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${TWIM1_ENABLE} ${TWIM_ENABLED}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_FREQUENCY} ${TWIM_FREQUENCY_400K}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_ADDRESS} ${ABSENT_I2C_ADDRESS}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_TXD_PTR} ${RAM_BUFFER}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_TXD_MAXCNT} 1
    Execute Command    sysbus WriteDoubleWord ${TWIM1_SHORTS} ${TWIM_SHORT_LASTTX_STOP}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_INTENSET} ${TWIM_INT_STOPPED_ERROR}
    Execute Command    sysbus WriteDoubleWord ${TWIM1_TASKS_STARTTX} 1
    # The address byte is still on the bus
    Register Should Be    ${TWIM1_EVENTS_ERROR}    0
    Run Emulation Briefly
    Register Should Be    ${TWIM1_EVENTS_ERROR}    1
    Register Should Be    ${TWIM1_ERRORSRC}    ${TWIM_ERRORSRC_ANACK}
    Register Should Be    ${TWIM1_EVENTS_STOPPED}    0
    Bit Should Be    ${NVIC_ISPR0}    ${TWIM1_IRQ}    1
    Execute Command    sysbus WriteDoubleWord ${TWIM1_TASKS_STOP} 1
    Register Should Be    ${TWIM1_EVENTS_STOPPED}    1
    Register Should Be    ${TWIM1_TXD_AMOUNT}    0
    Execute Command    sysbus WriteDoubleWord ${TWIM1_ERRORSRC} ${TWIM_ERRORSRC_ANACK}
    Register Should Be    ${TWIM1_ERRORSRC}    0

TWIM Reads The Identification Of The ST25DV
    [Documentation]    A write of the register address, then a read after a repeated start,
    ...    with the shortcuts of nrfx: the bytes reach RAM after the time of the bus.
    Create Tessera Machine
    Halt The Firmware
    # The tag boots within 0.6 ms of the power-up of the board
    Run Emulation Briefly
    Execute Command    sysbus WriteDoubleWord ${RAM_BUFFER} ${ST25DV_IDENTIFICATION_ADDRESS}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_ENABLE} ${TWIM_ENABLED}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_FREQUENCY} ${TWIM_FREQUENCY_400K}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_ADDRESS} ${ST25DV_SYSTEM_AREA}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_TXD_PTR} ${RAM_BUFFER}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_TXD_MAXCNT} 2
    Execute Command    sysbus WriteDoubleWord ${TWIM0_RXD_PTR} ${RAM_RECEIVE_BUFFER}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_RXD_MAXCNT} 13
    Execute Command    sysbus WriteDoubleWord ${TWIM0_SHORTS} ${TWIM_SHORTS_WRITE_READ}
    Execute Command    sysbus WriteDoubleWord ${TWIM0_TASKS_STARTTX} 1
    # 17 bytes of 9 bits at 400 kbps: about 0.4 ms
    Register Should Be    ${TWIM0_EVENTS_STOPPED}    0
    Run Emulation Briefly
    Register Should Be    ${TWIM0_EVENTS_STOPPED}    1
    Register Should Be    ${TWIM0_ERRORSRC}    0
    Register Should Be    ${TWIM0_TXD_AMOUNT}    2
    Register Should Be    ${TWIM0_RXD_AMOUNT}    13
    Register Should Be    ${RAM_RECEIVE_BUFFER}    ${ST25DV_IDENTIFICATION_START}
    ${uid_end}=    Evaluate    ${RAM_RECEIVE_BUFFER} + 8
    Register Should Be    ${uid_end}    ${ST25DV_UID_END}

ST25DV Follows Its Low-Power-Down Line And Drives Its GPO
    [Documentation]    NFC_LOW_PWR (P0.15) high puts the tag in low power down; an RF field
    ...    pulses NFC_INT (P0.31) for the IT_TIME of GPO2 (188 µs at the factory value).
    Create Tessera Machine
    Halt The Firmware
    Run Emulation Briefly
    ${state}=    Execute Command    sysbus.twim0.st25dv LowPowerDown
    Should Be Equal    ${state.strip()}    False
    ${mask}=    Evaluate    hex(1 << ${ST25DV_LOW_POWER_DOWN_PIN})
    Execute Command    sysbus WriteDoubleWord ${GPIO0_DIR_SET} ${mask}
    Execute Command    sysbus WriteDoubleWord ${GPIO0_OUT_SET} ${mask}
    Run Emulation Briefly
    ${state}=    Execute Command    sysbus.twim0.st25dv LowPowerDown
    Should Be Equal    ${state.strip()}    True
    Execute Command    sysbus.twim0.st25dv SetRfField true
    Input Pin Should Be After Run    ${ST25DV_GPO_PIN}    0
    ${pulses}=    Execute Command    sysbus.twim0.st25dv GpoPulses
    Should Be Equal As Integers    ${pulses.strip()}    1

STSAFE-A120 Follows Its Supply Switch And Reset Lines
    [Documentation]    Undriven, SEC_PW_CTRL (P0.17) leaves the supply off (gate pull-up) and
    ...    SEC_RST (P0.08) holds the device in reset (pull-down). P0.17 low switches the supply
    ...    on, P0.08 high releases RESET.
    Create Tessera Machine
    Halt The Firmware
    Run Emulation Briefly
    STSAFE-A120 State Should Be    Powered    False
    STSAFE-A120 State Should Be    InReset    True
    ${supply}=    Evaluate    hex(1 << ${STSAFE_SUPPLY_CONTROL_PIN})
    ${reset}=    Evaluate    hex(1 << ${STSAFE_RESET_PIN})
    Execute Command    sysbus WriteDoubleWord ${GPIO0_OUT_CLEAR} ${supply}
    Execute Command    sysbus WriteDoubleWord ${GPIO0_DIR_SET} ${supply}
    Run Emulation Briefly
    STSAFE-A120 State Should Be    Powered    True
    Execute Command    sysbus WriteDoubleWord ${GPIO0_OUT_SET} ${reset}
    Execute Command    sysbus WriteDoubleWord ${GPIO0_DIR_SET} ${reset}
    Run Emulation Briefly
    STSAFE-A120 State Should Be    InReset    False
    ${violations}=    Execute Command    sysbus.twim1.stsafe Violations
    Should Be Equal As Integers    ${violations.strip()}    0

UARTE Keeps A Byte That Arrives Before The Next Reception
    [Documentation]    The Zephyr driver receives byte by byte: at ENDRX it clears the event,
    ...    then triggers STARTRX. A byte that arrives between the two waits in the receive FIFO
    ...    and goes into the next buffer, as on the chip. Renode's own model writes it past the
    ...    buffer, and STARTRX loses it.
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${RAM_RECEIVE_BUFFER} 0
    Execute Command    sysbus WriteDoubleWord ${UARTE1_ENABLE} ${UARTE_ENABLED}
    Execute Command    sysbus WriteDoubleWord ${UARTE1_RXD_PTR} ${RAM_RECEIVE_BUFFER}
    Execute Command    sysbus WriteDoubleWord ${UARTE1_RXD_MAXCNT} 1
    Execute Command    sysbus WriteDoubleWord ${UARTE1_TASKS_STARTRX} 1
    Execute Command    sysbus.uarte1 WriteChar 0x41
    Register Should Be    ${UARTE1_EVENTS_ENDRX}    1
    Register Should Be    ${UARTE1_RXD_AMOUNT}    1
    Register Should Be    ${RAM_RECEIVE_BUFFER}    0x41
    Execute Command    sysbus WriteDoubleWord ${UARTE1_EVENTS_ENDRX} 0
    Execute Command    sysbus.uarte1 WriteChar 0x42
    # Nothing written past the 1-byte buffer
    Register Should Be    ${RAM_RECEIVE_BUFFER}    0x41
    Register Should Be    ${UARTE1_RXD_AMOUNT}    1
    Register Should Be    ${UARTE1_EVENTS_ENDRX}    0
    ${kept}=    Execute Command    sysbus.uarte1 BytesKeptBeforeStartRx
    Should Be Equal As Integers    ${kept.strip()}    1
    Execute Command    sysbus WriteDoubleWord ${UARTE1_TASKS_STARTRX} 1
    Register Should Be    ${RAM_RECEIVE_BUFFER}    0x42
    Register Should Be    ${UARTE1_RXD_AMOUNT}    1
    Register Should Be    ${UARTE1_EVENTS_ENDRX}    1

General Purpose Retention Register Survives A Reset
    Create Tessera Machine
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Execute Command    machine Reset
    Register Should Be    ${POWER_GPREGRET}    0x5A

Watchdog Resets The Machine When It Is Not Fed
    [Documentation]    The reset sets RESETREAS.DOG, which the firmware clears by writing 1,
    ...    stops the watchdog and clears the retained registers.
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Start The Watchdog    ${WDT_SHORT_CRV}
    Execute Command    emulation RunFor "${BEFORE_WDT_TIMEOUT}"
    Watchdog Resets Should Be    0
    Execute Command    emulation RunFor "${PAST_WDT_TIMEOUT}"
    Watchdog Resets Should Be    1
    Register Should Be    ${POWER_RESETREAS}    ${RESETREAS_DOG}
    Register Should Be    ${WDT_RUNSTATUS}    0
    Register Should Be    ${POWER_GPREGRET}    0
    Execute Command    sysbus WriteDoubleWord ${POWER_RESETREAS} ${RESETREAS_DOG}
    Register Should Be    ${POWER_RESETREAS}    0

Fed Watchdog Does Not Reset The Machine
    Create Tessera Machine
    Halt The Firmware
    Start The Watchdog    ${WDT_SHORT_CRV}
    FOR    ${reload}    IN RANGE    4
        Execute Command    emulation RunFor "${BEFORE_WDT_TIMEOUT}"
        Execute Command    sysbus WriteDoubleWord ${WDT_RR0} ${WDT_RELOAD_VALUE}
    END
    Watchdog Resets Should Be    0
    Register Should Be    ${WDT_RUNSTATUS}    1
    ${reloads}=    Execute Command    sysbus.watchdog Reloads
    Should Be Equal As Integers    ${reloads.strip()}    4    watchdog reloads

Watchdog Keeps Counting Across A Soft Reset
    [Documentation]    As on the chip: a soft reset does not stop the watchdog, its configuration
    ...    cannot be written while it runs, and RESETREAS tells no reset reason.
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Start The Watchdog    ${WDT_SHORT_CRV}
    Execute Command    machine Reset
    Halt The Firmware
    Register Should Be    ${WDT_RUNSTATUS}    1
    Register Should Be    ${POWER_RESETREAS}    0
    Register Should Be    ${POWER_GPREGRET}    0x5A
    Execute Command    sysbus WriteDoubleWord ${WDT_CRV} ${WDT_LONG_CRV}
    Register Should Be    ${WDT_CRV}    ${WDT_SHORT_CRV}
    Execute Command    emulation RunFor "${BEFORE_WDT_TIMEOUT}"
    Execute Command    emulation RunFor "${PAST_WDT_TIMEOUT}"
    Watchdog Resets Should Be    1
    Register Should Be    ${POWER_RESETREAS}    ${RESETREAS_DOG}

Pin Reset Stops The Watchdog And Clears The Retained Registers
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Start The Watchdog    ${WDT_SHORT_CRV}
    Execute Command    sysbus.power ControlWrite ${PIN_RESET_COMMAND} 0
    Execute Command    machine Reset
    Halt The Firmware
    Register Should Be    ${WDT_RUNSTATUS}    0
    Register Should Be    ${POWER_RESETREAS}    ${RESETREAS_RESETPIN}
    Register Should Be    ${POWER_GPREGRET}    0
    Execute Command    emulation RunFor "${BEFORE_WDT_TIMEOUT}"
    Execute Command    emulation RunFor "${PAST_WDT_TIMEOUT}"
    Watchdog Resets Should Be    0

Power-On Reset Stops The Watchdog And Clears The Reset Reasons
    Create Tessera Machine
    Halt The Firmware
    Execute Command    sysbus.power ControlWrite ${PIN_RESET_COMMAND} 0
    Execute Command    machine Reset
    Halt The Firmware
    Execute Command    sysbus WriteDoubleWord ${POWER_GPREGRET} 0x5A
    Start The Watchdog    ${WDT_SHORT_CRV}
    Execute Command    sysbus.power ControlWrite ${POWER_ON_RESET_COMMAND} 0
    Execute Command    machine Reset
    Halt The Firmware
    Register Should Be    ${WDT_RUNSTATUS}    0
    Register Should Be    ${POWER_RESETREAS}    0
    Register Should Be    ${POWER_GPREGRET}    0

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
    Create Terminal Tester    sysbus.uarte0

Run Emulation Briefly
    [Documentation]    Input changes from the monitor take effect at the next synchronisation
    ...    point of the emulation.
    Execute Command    emulation RunFor "0.001"

Halt The Firmware
    [Documentation]    Stops the CPU, so that the monitor drives a peripheral alone while the
    ...    emulation runs.
    Execute Command    cpu IsHalted true

Start The Watchdog
    [Documentation]    Sets the counter reload value and starts the watchdog, with reload
    ...    request register 0 enabled (its reset value).
    [Arguments]    ${counter_reload_value}
    Execute Command    sysbus WriteDoubleWord ${WDT_CRV} ${counter_reload_value}
    Execute Command    sysbus WriteDoubleWord ${WDT_TASKS_START} 1
    Register Should Be    ${WDT_RUNSTATUS}    1

Watchdog Resets Should Be
    [Documentation]    Resets of the machine by the watchdog model since it was created.
    [Arguments]    ${expected}
    ${resets}=    Execute Command    sysbus.watchdog WatchdogResets
    Should Be Equal As Integers    ${resets.strip()}    ${expected}    watchdog resets

STSAFE-A120 State Should Be
    [Documentation]    A boolean property of the STSAFE-A120 model.
    [Arguments]    ${property}    ${expected}
    ${state}=    Execute Command    sysbus.twim1.stsafe ${property}
    Should Be Equal    ${state.strip()}    ${expected}    STSAFE-A120 ${property}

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
