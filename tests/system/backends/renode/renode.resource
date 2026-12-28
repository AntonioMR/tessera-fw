# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

*** Settings ***
Documentation       Renode backend of the system-test keywords (see badge.resource).
...
...                 The badge is the Tessera Renode platform (renode/), running an application
...                 image built without bootloaders or the merged image of a sysbuild build. Each
...                 test creates the machine with an erased flash state of its own. Run with
...                 renode-test, which provides RENODEKEYWORDS.
...                 Other images: --variable APPLICATION_ELF:<absolute path>,
...                 --variable BOOT_CHAIN_BUILD:<absolute path> (and BOOT_CHAIN_RELEASE_BUILD,
...                 SERIAL_RECOVERY_BUILD)
Library             OperatingSystem
Library             Process
Library             ${CURDIR}/../../resources/led_pattern.py
Library             ${CURDIR}/../../resources/boot_timing.py
Resource            ${RENODEKEYWORDS}


*** Variables ***
${APPLICATION_ELF}              ${CURDIR}/../../../../build/renode/zephyr/zephyr.elf
${BOOT_CHAIN_BUILD}             ${CURDIR}/../../../../build/renode-boot-chain
${BOOT_CHAIN_RELEASE_BUILD}     ${CURDIR}/../../../../build/renode-boot-chain-release
${SERIAL_RECOVERY_BUILD}        ${CURDIR}/../../../../build/renode-serial-recovery
${MERGED_HEX}                   merged_tessera_nrf52840.hex
# ELF of the application in a sysbuild build; the test images of make_boot_test_images.py are
# signed copies of it, with the same addresses
${BOOT_CHAIN_APPLICATION_ELF}    app/zephyr/zephyr.elf
${BOOT_TEST_IMAGES}             boot-test-images
# Robot Framework variable file of make_boot_test_images.py with the versions of the images
${BOOT_TEST_IMAGE_VERSIONS}     versions.py
${RENODE_PLATFORM}              ${CURDIR}/../../../../renode
${STATE_ROOT}                   ${OUTPUT DIR}/flash-state
${LOG_TIMEOUT}                  10
${HARDWARE_REVISION_STRAPS}     3

# Virtual time after which the application has started, from power-up
${APPLICATION_START_TIME}       3

# Fault injection (Make A Module Hang and the next keywords): CPU hooks on functions of the
# application image, whose addresses this tool reads from its ELF
${NM}                           arm-zephyr-eabi-nm
# Busy wait of a hang, in microseconds of arch_busy_wait(): beyond every job time limit and the
# watchdog timeout. On Renode it lasts about half that much virtual time
${HANG_BUSY_WAIT_US}            60000000
# Write through a null pointer: memset() of this many bytes of this value at address 0
${NULL_WRITE_VALUE}             0x55
${NULL_WRITE_SIZE}              4
# Watchdog feed of the Zephyr driver, called by the supervisor once per check period, and a time
# longer than the longest check period (on battery, 5 s)
${WATCHDOG_FEED_FUNCTION}       wdt_nrf_feed
${SUPERVISOR_CHECK_TIME}        6

# Control commands of the POWER model (renode/models/nrf52840_power.py): the next reset of the
# machine is a pin reset, or a power-on reset
${PIN_RESET_COMMAND}            1
${POWER_ON_RESET_COMMAND}       2

# Virtual time that brings the machine to a synchronisation point (see Power Down The Badge): one
# quantum. A shorter run overflows in Renode 1.17 when the machine was paused inside a quantum.
${SYNCHRONISATION_TIME}         0.0001

# Pulse that primes a button before it is pressed (see Prime Button), and the time for the
# debounce of gpio-keys (30 ms) to end after it
${BUTTON_PRIME_PULSE}           0.001
${BUTTON_PRIME_SETTLE}          0.1
# Application slot (primary) of the flash layout
${APPLICATION_SLOT_START}       0x30000
${APPLICATION_SLOT_END}         0x94000
# MCUboot slots S0 and S1 of the flash layout
${MCUBOOT_SLOTS_START}          0x8000
${MCUBOOT_SLOTS_END}            0x30000

# Serial recovery of the serial recovery build: on uart1, bridged to this pseudo-terminal of the
# host. smpmgr waits for each response for the transport timeout, in seconds, and splits each
# request into at most this many lines of 128 bytes (BOOT_MAX_LINE_INPUT_LEN). MCUboot has 8 line
# buffers (BOOT_LINE_BUFS) and frees the one of a line only when it reads the next line: 4 lines
# per request leave a margin.
${SERIAL_RECOVERY_PORT}         ${TEMPDIR}/tessera-serial-recovery
${SMPMGR_TRANSPORT_TIMEOUT}     60
${SERIAL_RECOVERY_LINE_BUFFERS}    4
# Message of MCUboot when a line from the host finds no free line buffer
${LINE_BUFFER_OVERFLOW}         Not enough memory to store incoming data!
# Time limit of one smpmgr command: an upload of the application takes under a minute
${SMPMGR_COMMAND_TIMEOUT}       300s

# Boot mode shared by the application and MCUboot (zephyr,boot-mode): POWER.GPREGRET[0], kept
# across resets by the POWER model, and its values (BOOT_MODE_TYPE_* of Zephyr)
${BOOT_MODE_REGISTER}           0x4000051C
${BOOT_MODE_NORMAL}             0
${BOOT_MODE_BOOTLOADER}         1

# Update report of MCUboot to the application (node update_report): POWER.GPREGRET2, kept across
# resets by the POWER model, 0 when there is no report
${UPDATE_REPORT_REGISTER}       0x40000520
${UPDATE_REPORT_NONE}           0

# Transfers that the STSAFE-A120 model refuses to stop answering: more than the attempts of every
# transfer of a test (the driver tries each one up to 500 times)
${SECURE_ELEMENT_REFUSED_TRANSFERS}    100000

# Badge time between two reads of an LED that should turn on
${LED_POLL_STEP}                0.05

# The LEDs of the badge by name, LED-2 System Status (sys_led) and LED-3 USB Session (usb_led),
# whose edges the recorder of the platform saves (renode/led_recorder.py), and the tolerance of each
# step of their patterns, in milliseconds. The firmware times the steps on the RTC, at 32768 Hz,
# from the start of the pattern: a step is at most one tick (31 µs) off, unless a busy thread of
# higher priority delays the LED queue.
&{LED_PERIPHERALS}              LED-2=sysbus.gpio0.sys_led    LED-3=sysbus.gpio0.usb_led
${LED_STEP_TOLERANCE}           2

# Boot milestones (renode/boot_timing.py, tests/system/resources/boot_timing.py): CPU hooks at the
# entry of these functions, named <image>.<function> after the image directory of the sysbuild
# build. b0 starts at z_arm_reset and verifies MCUboot from bl_validate_firmware_local; MCUboot
# starts at z_arm_reset, verifies the application in boot_go, and calls mcuboot_status_change with
# BOOTABLE_IMAGE_FOUND before it starts it; the application starts at z_arm_reset, then runs main.
@{BOOT_MILESTONE_FUNCTIONS}     b0.z_arm_reset    b0.bl_validate_firmware_local
...                             mcuboot.z_arm_reset    mcuboot.boot_go
...                             mcuboot.mcuboot_status_change    app.z_arm_reset    app.main
${MCUBOOT_STATUS_BOOTABLE_IMAGE_FOUND}    2
# Milestones of a boot, in order: to the first lit step of LED-2 by the application, the start
# pattern of its Run state, or by MCUboot in recovery mode
@{APPLICATION_BOOT_MILESTONES}  b0.z_arm_reset    b0.bl_validate_firmware_local
...                             mcuboot.z_arm_reset    mcuboot.boot_go
...                             mcuboot.mcuboot_status_change=${MCUBOOT_STATUS_BOOTABLE_IMAGE_FOUND}
...                             app.z_arm_reset    app.main    LED-2=1
@{RECOVERY_BOOT_MILESTONES}     b0.z_arm_reset    b0.bl_validate_firmware_local
...                             mcuboot.z_arm_reset    LED-2=1

# nRF52840 ACL: one region per 16 bytes from ACL[0].ADDR; PERM bit 1 disables writes
${ACL_REGION_ADDRESS}           0x4001E800
${ACL_REGION_SIZE}              0x4001E804
${ACL_REGION_PERMISSION}        0x4001E808
${ACL_REGION_STRIDE}            0x10
${ACL_REGION_COUNT}             8
${ACL_PERMISSION_WRITE_DISABLE}    0x2

# Monotonic stores of MCUboot (lib/bootloader/monotonic_store): slots of 8 bytes from the start of
# their flash page, each the value then its complement. The security counter of the application
# (lib/bootloader/security_counter) and the first valid key of MCUboot (lib/bootloader/key_revocation)
${SECURITY_COUNTER_START}       0xFF000
${KEY_REVOCATION_START}         0xFE000
${MONOTONIC_STORE_SLOT_SIZE}    8
${MONOTONIC_STORE_COMPLEMENT_OFFSET}    4
${ERASED_WORD}                  0xFFFFFFFF
# Settings storage (storage_partition): 6 pages of 4 KB, at the start of the storage memory of
# the flash model of the data partitions (sysbus.flash_settings_storage)
${SETTINGS_STORAGE_START}       0xF8000
${SETTINGS_STORAGE_PAGES}       6
${FLASH_PAGE_SIZE}              0x1000
${FLASH_WORD_SIZE}              4

# ST25DV model (renode/models/st25dv/), monitor path
${NFC_TAG}                      sysbus.twim0.st25dv

# STSAFE-A120 model (renode/models/stsafe_a120/), monitor path
${SECURE_ELEMENT}               sysbus.twim1.stsafe

# Half period of the 1 Hz blink of the charger status output on a fault (BQ25170)
${CHARGER_FAULT_BLINK_HALF_PERIOD}    0.5

# System OFF: POWER.SYSTEMOFF, and the PIN_CNF registers of P0 with their SENSE field
${POWER_SYSTEMOFF}              0x40000500
${GPIO0_PIN_CNF}                0x50000700
${PIN_CNF_STRIDE}               4
${PIN_CNF_SENSE_SHIFT}          16
${PIN_CNF_SENSE_MASK}           0x3
${PIN_CNF_SENSE_HIGH}           2
${PIN_CNF_SENSE_LOW}            3
# Wake-up lines: BOOT (P0.25, active low) and NFC_INT (P0.31, active high)
${BOOT_PIN}                     25
${USER_PIN}                     27
${NFC_INTERRUPT_PIN}            31


*** Keywords ***
Start The Test Bench
    Setup

Stop The Test Bench
    Teardown

Prepare The Badge
    [Documentation]    Creates the machine with the application programmed and a private,
    ...    erased flash state. The emulation is not started: the badge is powered off.
    Create The Machine With An Erased Flash State
    Set Test Variable    ${RUNNING_ELF}    ${APPLICATION_ELF}
    Execute Command    $bin=@${APPLICATION_ELF}
    Execute Command    include @${RENODE_PLATFORM}/tessera_application.resc
    Create Terminal Tester    sysbus.uarte0    timeout=${LOG_TIMEOUT}

Prepare The Badge With The Boot Chain
    [Documentation]    Creates the machine with the merged image of the build programmed (b0,
    ...    provision data, MCUboot S0 and S1, application) and a private, erased flash state.
    ...    The emulation is not started: the badge is powered off.
    [Arguments]    ${build_type}=debug
    ${build}=    Set Variable If    "${build_type}" == "release"
    ...    ${BOOT_CHAIN_RELEASE_BUILD}    ${BOOT_CHAIN_BUILD}
    Set Test Variable    ${BOOT_CHAIN}    ${build}
    Create The Machine With An Erased Flash State
    Set Test Variable    ${RUNNING_ELF}    ${build}/${BOOT_CHAIN_APPLICATION_ELF}
    Execute Command    $hex=@${build}/${MERGED_HEX}
    Execute Command    include @${RENODE_PLATFORM}/tessera_boot_chain.resc
    Create Terminal Tester    sysbus.uarte0    timeout=${LOG_TIMEOUT}

Prepare The Badge For Serial Recovery
    [Documentation]    Like Prepare The Badge With The Boot Chain, with the serial recovery build:
    ...    Renode has no USB host for the CDC ACM interface of the product, so the MCUboot of this
    ...    build serves serial recovery on uart1, bridged to a pseudo-terminal of the host
    ...    (${SERIAL_RECOVERY_PORT}). The emulation is not started: the badge is powered off.
    Set Test Variable    ${BOOT_CHAIN}    ${SERIAL_RECOVERY_BUILD}
    Create The Machine With An Erased Flash State
    Set Test Variable    ${RUNNING_ELF}    ${SERIAL_RECOVERY_BUILD}/${BOOT_CHAIN_APPLICATION_ELF}
    Execute Command    $hex=@${SERIAL_RECOVERY_BUILD}/${MERGED_HEX}
    Execute Command    include @${RENODE_PLATFORM}/tessera_boot_chain.resc
    Execute Command
    ...    emulation CreateUartPtyTerminal "serial_recovery" "${SERIAL_RECOVERY_PORT}" true
    Execute Command    connector Connect sysbus.uarte1 serial_recovery
    Create Terminal Tester    sysbus.uarte0    timeout=${LOG_TIMEOUT}

Send To Serial Recovery
    [Documentation]    Runs an smpmgr command against serial recovery, while the badge runs, and
    ...    returns its output, without colours. smpmgr also ends with status 0 when the badge
    ...    answers with an SMP error: the callers read the output.
    [Arguments]    @{command}
    ${result}=    Run Process    smpmgr    --port    ${SERIAL_RECOVERY_PORT}
    ...    --timeout    ${SMPMGR_TRANSPORT_TIMEOUT}
    ...    --line-buffers    ${SERIAL_RECOVERY_LINE_BUFFERS}    @{command}
    ...    timeout=${SMPMGR_COMMAND_TIMEOUT}    env:NO_COLOR=1    env:TERM=dumb
    Log    smpmgr @{command}:\n${result.stdout}\n${result.stderr}
    IF    ${result.rc} != 0
        ${overflow}    ${line}=    Run Keyword And Ignore Error
        ...    Wait For Line On Uart    ${LINE_BUFFER_OVERFLOW}    timeout=0
        ${cause}=    Set Variable If    "${overflow}" == "PASS"
        ...    MCUboot lost a line: ${LINE_BUFFER_OVERFLOW}    no line buffer overflow in the log
        Fail    smpmgr @{command} failed (${cause}):\n${result.stdout}\n${result.stderr}
    END
    RETURN    ${result.stdout}

Serial Recovery Test Image
    [Documentation]    Path of an image of make_boot_test_images.py for an upload.
    [Arguments]    ${image}
    RETURN    ${BOOT_CHAIN}/${BOOT_TEST_IMAGES}/${image}

Prepare The Badge With A Test Image
    [Documentation]    Creates the machine with a test image built for the board programmed
    ...    instead of the application, and a private, erased flash state. The emulation is not
    ...    started: the badge is powered off.
    [Arguments]    ${image}
    Create The Machine With An Erased Flash State
    Set Test Variable    ${RUNNING_ELF}    ${image}
    Execute Command    $bin=@${image}
    Execute Command    include @${RENODE_PLATFORM}/tessera_application.resc
    Create Terminal Tester    sysbus.uarte0    timeout=${LOG_TIMEOUT}

Create The Machine With An Erased Flash State
    Set Test Variable    ${BADGE_POWERED}    ${False}
    Reset Emulation
    # Monitor paths cannot hold spaces
    ${test_directory}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${state_directory}=    Set Variable    ${STATE_ROOT}/${test_directory}
    Remove Directory    ${state_directory}    recursive=True
    Execute Command    $state_directory=@${state_directory}

Program Boot Test Image
    [Documentation]    Programs the image over the flash, like a programmer: only its own
    ...    addresses change. The badge must be powered off.
    [Arguments]    ${image}
    Execute Command    sysbus LoadHEX @${BOOT_CHAIN}/${BOOT_TEST_IMAGES}/${image}

Import Boot Test Image Versions
    [Documentation]    Imports the versions of the images of make_boot_test_images.py as suite
    ...    variables: those of the debug boot chain build, or with the argument serial recovery,
    ...    those of the serial recovery build.
    [Arguments]    ${build_type}=boot chain
    ${build}=    Set Variable If    "${build_type}" == "serial recovery"
    ...    ${SERIAL_RECOVERY_BUILD}    ${BOOT_CHAIN_BUILD}
    Import Variables    ${build}/${BOOT_TEST_IMAGES}/${BOOT_TEST_IMAGE_VERSIONS}

Release The Badge
    Test Teardown

Set Hardware Revision Straps
    [Documentation]    Drives the HW_VER[2:0] straps of the board model: HW_VER_0 is bit 0.
    [Arguments]    ${revision}
    FOR    ${bit}    IN RANGE    ${HARDWARE_REVISION_STRAPS}
        ${level}=    Evaluate    "asserted" if (${revision} >> ${bit}) & 1 else "released"
        Execute Command    board_input "hardware_version_${bit}" "${level}"
    END

Connect USB Power
    [Documentation]    Plugs the USB cable: VBUS, and the power-good output of the charger.
    Execute Command    runMacro $usb_connect

Disconnect USB Power
    [Documentation]    Unplugs the USB cable.
    Execute Command    runMacro $usb_disconnect

Start Charging
    [Documentation]    The charger asserts its status output (CHG_STAT): a charge in progress.
    Execute Command    runMacro $charger_charging

Finish Charging
    [Documentation]    The charger releases its status output: the charge is complete.
    Execute Command    runMacro $charger_not_charging

Make The Charger Report A Fault
    [Documentation]    The charger blinks its status output at 1 Hz, as on a fault, for the
    ...    given seconds of badge time, then leaves it released: the charge complete. The badge
    ...    must be powered up. The firmware samples the output, so no GPIO event is involved.
    [Arguments]    ${seconds}=3
    Should Be True    ${BADGE_POWERED}    Power up the badge before the charger fault
    ${changes}=    Evaluate    int(${seconds} / ${CHARGER_FAULT_BLINK_HALF_PERIOD})
    Execute Command    pause
    FOR    ${index}    IN RANGE    ${changes}
        ${level}=    Set Variable If    ${index} % 2 == 0    asserted    released
        Execute Command    board_input "charger_status" "${level}"
        Execute Command    emulation RunFor "${CHARGER_FAULT_BLINK_HALF_PERIOD}"
    END
    Execute Command    board_input "charger_status" "released"
    Start Emulation

Power Up The Badge
    Start Emulation
    Set Test Variable    ${BADGE_POWERED}    ${True}

Power Down The Badge
    [Documentation]    Removes the power: the next power-up is a power-on reset, from the reset
    ...    vector. The flash and the UICR keep their content. The RAM loses it (cleared, where
    ...    the chip leaves it undefined), and so do the retained registers of POWER; RESETREAS
    ...    reads 0 and the watchdog stops. Before the reset the machine runs to its next
    ...    synchronisation point, so that the actions its peripheral models deferred to that point
    ...    act on the firmware that asked for them: the UART model of Renode defers the interrupt
    ...    enables, which would otherwise reach the next firmware (docs/renode_platform.md,
    ...    section 6).
    Execute Command    pause
    Execute Command    emulation RunFor "${SYNCHRONISATION_TIME}"
    Execute Command    sysbus.power ControlWrite ${POWER_ON_RESET_COMMAND} 0
    Execute Command    machine Reset
    Execute Command    sysbus.ram ZeroAll
    Set Test Variable    ${BADGE_POWERED}    ${False}

Press The Reset Button
    [Documentation]    Presses and releases the RESET switch (SW1, nRESET): a pin reset, and the
    ...    badge starts again from the reset vector. RESETREAS reports it, the retained registers
    ...    of POWER are cleared and the watchdog stops; the RAM keeps its content. The badge must
    ...    be powered up. The machine runs to a synchronisation point first, as in Power Down The
    ...    Badge.
    Should Be True    ${BADGE_POWERED}    Power up the badge before pressing RESET
    Execute Command    pause
    Execute Command    emulation RunFor "${SYNCHRONISATION_TIME}"
    Execute Command    sysbus.power ControlWrite ${PIN_RESET_COMMAND} 0
    Execute Command    machine Reset
    Start Emulation

Let The Badge Run
    [Documentation]    The badge runs for the given seconds of virtual time. The badge must be
    ...    powered up.
    [Arguments]    ${seconds}
    Should Be True    ${BADGE_POWERED}    Power up the badge before letting it run
    Execute Command    pause
    Execute Command    emulation RunFor "${seconds}"
    Start Emulation

Skip The Time While The Badge Sleeps
    [Documentation]    While the processor sleeps (WFI), the virtual time advances at once to
    ...    the next event instead of with the host time. Set before power-up.
    Execute Command    emulation SetGlobalAdvanceImmediately true

Press Button
    [Documentation]    Presses a button ${times} times, each press held ${held} seconds and the
    ...    presses ${gap} seconds apart, in virtual time, then lets the badge run. The badge
    ...    must be powered up, with the application started.
    [Arguments]    ${button}    ${held}=0.1    ${times}=1    ${gap}=0.2
    ${input}=    Button Input    ${button}
    Should Be True    ${BADGE_POWERED}    Power up the badge before pressing a button
    Execute Command    pause
    Prime Button    ${input}
    FOR    ${index}    IN RANGE    ${times}
        IF    ${index} > 0    Execute Command    emulation RunFor "${gap}"
        Execute Command    board_input "${input}" "asserted"
        Execute Command    emulation RunFor "${held}"
        Execute Command    board_input "${input}" "released"
    END
    Start Emulation

Hold Button
    [Documentation]    Presses a button and keeps it pressed. Before power-up, the button is
    ...    pressed when the badge starts.
    [Arguments]    ${button}
    ${input}=    Button Input    ${button}
    IF    ${BADGE_POWERED}
        Execute Command    pause
        Prime Button    ${input}
        Execute Command    board_input "${input}" "asserted"
        Start Emulation
    ELSE
        Execute Command    board_input "${input}" "asserted"
    END

Release Button
    [Documentation]    Releases a button.
    [Arguments]    ${button}
    ${input}=    Button Input    ${button}
    Execute Command    board_input "${input}" "released"

Button Input
    [Documentation]    The board input of a button, BOOT or USER (renode/board_inputs.py).
    [Arguments]    ${button}
    IF    "${button}" == "BOOT"
        RETURN    boot_button
    ELSE IF    "${button}" == "USER"
        RETURN    user_button
    END
    Fail    Button ${button} is not on the Renode platform

Prime Button
    [Documentation]    Workaround for the GPIOTE model of Renode 1.17, which misses the first edge
    ...    of a pin after its event channel is configured when that edge goes from high to low:
    ...    the press of a button, active low. A pulse of ${BUTTON_PRIME_PULSE} seconds before the
    ...    press ends with a rising edge, which the model reports. The debounce of gpio-keys
    ...    then reads the button released, as before, so the pulse gives no input event,
    ...    whether the model misses its falling edge or not. The machine must be paused; it
    ...    stays paused. docs/renode_platform.md, section 6.
    [Arguments]    ${input}
    Execute Command    board_input "${input}" "asserted"
    Execute Command    emulation RunFor "${BUTTON_PRIME_PULSE}"
    Execute Command    board_input "${input}" "released"
    Execute Command    emulation RunFor "${BUTTON_PRIME_SETTLE}"

Bring An NFC Reader Near The Badge
    [Documentation]    The field of an NFC reader appears at the antenna of the tag.
    Act On The NFC Tag    SetRfField true

Take The NFC Reader Away
    [Documentation]    The field of the NFC reader disappears.
    Act On The NFC Tag    SetRfField false

Move An NFC Reader Past The Badge
    [Documentation]    The field of an NFC reader appears at the antenna of the tag for ${held}
    ...    seconds and disappears, ${times} times, each appearance ${interval} seconds after the
    ...    previous one, in badge time. The emulation stays paused between the steps, so that the
    ...    times are exact, then the badge runs on. The badge must be powered up.
    [Arguments]    ${times}=1    ${interval}=0.3    ${held}=0.1
    Should Be True    ${BADGE_POWERED}    Power up the badge before moving a reader past it
    ${gap}=    Evaluate    round(${interval} - ${held}, 6)
    Should Be True    ${gap} > 0    The field must disappear before it appears again
    Execute Command    pause
    FOR    ${index}    IN RANGE    ${times}
        IF    ${index} > 0    Execute Command    emulation RunFor "${gap}"
        Execute Command    ${NFC_TAG} SetRfField true
        Execute Command    emulation RunFor "${held}"
        Execute Command    ${NFC_TAG} SetRfField false
    END
    Start Emulation

Make The NFC Reader Hold The Tag
    [Documentation]    The NFC reader keeps the RF interface of the tag busy, as in the middle of
    ...    a request: the tag acknowledges no I2C transfer until the reader releases it. Before or
    ...    after power-up.
    Act On The NFC Tag    SetRfBusy true

Make The NFC Reader Release The Tag
    [Documentation]    The NFC reader ends its request: the tag answers its I2C transfers again.
    Act On The NFC Tag    SetRfBusy false

Write The Tag Over NFC
    [Documentation]    The NFC reader writes one to four 4-byte blocks of the user memory of the
    ...    tag at the offset: data in hexadecimal. The reader must be near. Fails if the tag
    ...    refuses the write.
    [Arguments]    ${offset}    ${data}
    ${written}=    Act On The NFC Tag    WriteOverRf ${offset} "${data}"
    Should Be Equal    ${written}    True    The tag refused the NFC write at ${offset}

Read The Tag Over NFC
    [Documentation]    The NFC reader reads bytes of the user memory of the tag: returns them in
    ...    hexadecimal, separated by spaces. The model reads them as a reader without password
    ...    protection would.
    [Arguments]    ${offset}    ${length}
    ${data}=    Execute Command    ${NFC_TAG} ReadMemory ${offset} ${length}
    RETURN    ${data.strip()}

NFC Interrupt Should Have Pulsed
    [Documentation]    The tag has pulsed its interrupt output (GPO, NFC_INT) this number of
    ...    times since the badge was prepared.
    [Arguments]    ${count}
    ${pulses}=    Execute Command    ${NFC_TAG} GpoPulses
    Should Be Equal As Integers    ${pulses.strip()}    ${count}    NFC_INT pulses

Act On The NFC Tag
    [Documentation]    Calls a method of the ST25DV model with the emulation paused, so that it
    ...    takes effect at one instant of virtual time, and resumes a powered badge. Returns the
    ...    output of the call.
    [Arguments]    ${call}
    IF    ${BADGE_POWERED}    Execute Command    pause
    ${output}=    Execute Command    ${NFC_TAG} ${call}
    IF    ${BADGE_POWERED}    Start Emulation
    RETURN    ${output.strip()}

Make A Module Hang
    [Documentation]    From the next start of the module on, at every boot until Stop Injecting
    ...    Faults, its init function never ends: it spins in a busy wait, so its work item runs
    ...    beyond its job time limit. A CPU hook at the entry of the init function of the module
    ...    (<module>_module_init) jumps to arch_busy_wait() instead.
    [Arguments]    ${module}
    ${busy_wait}=    Function Address    arch_busy_wait
    Inject At Function    ${module}_module_init
    ...    self.SetRegisterUnsafe(0, V.Create(${HANG_BUSY_WAIT_US}, 32))
    ...    self.PC = V.Create(${busy_wait}, 32)

Make A Module Fault
    [Documentation]    From the next start of the module on, at every boot until Stop Injecting
    ...    Faults, its init function writes through a null pointer: a CPU hook at the entry of
    ...    the init function of the module (<module>_module_init) jumps to memset() on address 0.
    [Arguments]    ${module}
    ${memset}=    Function Address    memset
    Inject At Function    ${module}_module_init
    ...    self.SetRegisterUnsafe(0, V.Create(0, 32))
    ...    self.SetRegisterUnsafe(1, V.Create(${NULL_WRITE_VALUE}, 32))
    ...    self.SetRegisterUnsafe(2, V.Create(${NULL_WRITE_SIZE}, 32))
    ...    self.PC = V.Create(${memset}, 32)

Stop The Supervisor
    [Documentation]    The supervisor stops at its next check, as if it hung, for this boot
    ...    only: it no longer checks the modules nor feeds the watchdog. A CPU hook at the entry
    ...    of the watchdog feed of the driver jumps to arch_busy_wait(); the badge runs for one
    ...    check period, so that the hook acts, then the hook is removed. The badge must be
    ...    powered up, with the application started.
    Should Be True    ${BADGE_POWERED}    Power up the badge before stopping the supervisor
    ${busy_wait}=    Function Address    arch_busy_wait
    Execute Command    pause
    ${feed}=    Inject At Function    ${WATCHDOG_FEED_FUNCTION}
    ...    self.SetRegisterUnsafe(0, V.Create(${HANG_BUSY_WAIT_US}, 32))
    ...    self.PC = V.Create(${busy_wait}, 32)
    Execute Command    emulation RunFor "${SUPERVISOR_CHECK_TIME}"
    Execute Command    sysbus.cpu RemoveHooksAt ${feed}
    Start Emulation

Stop Injecting Faults
    [Documentation]    Removes every injected fault: the next starts of the modules run normally.
    ...    A hang or a fault already under way goes on.
    Execute Command    sysbus.cpu RemoveAllHooks

Inject At Function
    [Documentation]    Adds a CPU hook at the entry of a function of the application image: the
    ...    Python statements run in order when the CPU reaches it, with RegisterValue imported as
    ...    V (a register takes a RegisterValue, not an integer). Returns the address.
    [Arguments]    ${function}    @{statements}
    ${address}=    Function Address    ${function}
    ${script}=    Catenate    SEPARATOR=;${SPACE}
    ...    from Antmicro.Renode.Peripherals.CPU import RegisterValue as V    @{statements}
    Execute Command    sysbus.cpu AddHook ${address} "${script}"
    RETURN    ${address}

Function Address
    [Documentation]    Address of a function of the application image, or of the image of the
    ...    ELF given, read from the ELF with ${NM}: Renode cannot load the symbols of the image
    ...    without breaking its boot. The Thumb bit is cleared: a CPU hook takes the address of the
    ...    instruction.
    [Arguments]    ${function}    ${elf}=${RUNNING_ELF}
    # The symbols do not fit in a pipe, and Run Process reads it only once the process ends: nm
    # writes them to a file, of this process (the tests may run in parallel).
    ${process}=    Evaluate    os.getpid()    modules=os
    ${symbol_file}=    Set Variable    ${TEMPDIR}/tessera-symbols-${process}.txt
    ${result}=    Run Process    ${NM}    --defined-only    ${elf}    stdout=${symbol_file}
    Should Be Equal As Integers    ${result.rc}    0    ${NM} failed: ${result.stderr}
    # The output is read from the file
    ${symbols}=    Evaluate    [line.split() for line in $result.stdout.splitlines()]
    Remove File    ${symbol_file}
    ${addresses}=    Evaluate
    ...    [int(fields[0], 16) & ~1 for fields in $symbols if fields[2:] == [$function]]
    Length Should Be    ${addresses}    1    Function ${function} in ${elf}
    ${address}=    Evaluate    hex(${addresses}[0])
    RETURN    ${address}

Log Should Show
    [Documentation]    Waits for the next log line that contains the text, on the console UART.
    [Arguments]    ${text}
    Wait For Line On Uart    ${text}

Pause The Badge At The Log Line
    [Documentation]    Waits for the next log line that contains the text, as Log Should Show,
    ...    and pauses the emulation at that line: the test bench changes before the firmware goes
    ...    on. Resume The Badge goes on.
    [Arguments]    ${text}
    Wait For Line On Uart    ${text}    pauseEmulation=True

Resume The Badge
    [Documentation]    Goes on after Pause The Badge At The Log Line.
    Start Emulation

Log Line Values
    [Documentation]    Waits for the next log line that matches the regular expression, within
    ...    the time in virtual seconds, and returns the values of its groups.
    [Arguments]    ${pattern}    ${seconds}=${LOG_TIMEOUT}
    ${line}=    Wait For Line On Uart    ${pattern}    timeout=${seconds}    treatAsRegex=True
    RETURN    ${line.Groups}

Log Should Not Show
    [Documentation]    Fails if a log line that contains the text appears within the time.
    [Arguments]    ${text}    ${seconds}
    Should Not Be On Uart    ${text}    timeout=${seconds}

Console Should Stay Silent
    [Documentation]    Fails if any character appears on the console UART within the time, even
    ...    without an end of line.
    [Arguments]    ${seconds}
    Should Not Be On Uart    .    timeout=${seconds}    treatAsRegex=True
    ...    includeUnfinishedLine=True

Application Should Be Running
    [Documentation]    Runs the badge for the start-up time of the application, in virtual time,
    ...    and checks that the CPU executes from the application slot.
    Execute Command    pause
    Execute Command    emulation RunFor "${APPLICATION_START_TIME}"
    ${pc}=    Execute Command    sysbus.cpu PC
    ${pc}=    Convert To Integer    ${pc.strip()}
    Should Be True    ${APPLICATION_SLOT_START} <= ${pc} < ${APPLICATION_SLOT_END}
    ...    The CPU executes at ${pc}, outside the application slot

Bootloader Should Be Running
    [Documentation]    Checks at once, without running the badge, that the CPU executes from the
    ...    MCUboot slots.
    Execute Command    pause
    ${pc}=    Execute Command    sysbus.cpu PC
    Start Emulation
    ${pc}=    Convert To Integer    ${pc.strip()}
    Should Be True    ${MCUBOOT_SLOTS_START} <= ${pc} < ${MCUBOOT_SLOTS_END}
    ...    The CPU executes at ${pc}, outside the MCUboot slots

LED Should Be On
    [Documentation]    The LED (LED-2 or LED-3) is lit now.
    [Arguments]    ${led}
    ${lit}=    LED Is Lit    ${led}
    Should Be True    ${lit}    ${led} is off

LED Should Be Off
    [Documentation]    The LED (LED-2 or LED-3) is off now.
    [Arguments]    ${led}
    ${lit}=    LED Is Lit    ${led}
    Should Not Be True    ${lit}    ${led} is lit

LED Should Turn On
    [Documentation]    Runs the badge in steps of ${LED_POLL_STEP} seconds of badge time until
    ...    the LED is lit, for at most the given seconds. For an image without a log: the release
    ...    build. The badge must be powered up.
    [Arguments]    ${led}    ${seconds}
    Should Be True    ${BADGE_POWERED}    Power up the badge before waiting for ${led}
    ${peripheral}=    LED Peripheral    ${led}
    ${steps}=    Evaluate    int(${seconds} / ${LED_POLL_STEP})
    Execute Command    pause
    FOR    ${step}    IN RANGE    ${steps}
        Execute Command    emulation RunFor "${LED_POLL_STEP}"
        ${state}=    Execute Command    ${peripheral} State
        IF    "${state.strip()}" == "True"
            Start Emulation
            RETURN
        END
    END
    Start Emulation
    Fail    ${led} stayed off for ${seconds} seconds

LED Is Lit
    [Documentation]    Reads the LED with the machine paused, so that the read is at one instant.
    [Arguments]    ${led}
    ${peripheral}=    LED Peripheral    ${led}
    Execute Command    pause
    ${state}=    Execute Command    ${peripheral} State
    IF    ${BADGE_POWERED}    Start Emulation
    ${lit}=    Evaluate    $state.strip() == "True"
    RETURN    ${lit}

LED Peripheral
    [Documentation]    The peripheral of an LED of the badge in the platform: LED-2 or LED-3.
    [Arguments]    ${led}
    Should Contain    ${LED_PERIPHERALS}    ${led}    The badge has no LED ${led}
    RETURN    ${LED_PERIPHERALS}[${led}]

Watch LED
    [Documentation]    Records the edges of the LED from now on, forgetting those recorded before.
    ...    After Prepare The Badge, before or after power-up.
    [Arguments]    ${led}
    ${peripheral}=    LED Peripheral    ${led}
    Execute Command    led_watch "${peripheral}"

LED Should Show Pattern
    [Documentation]    Runs the badge for the given seconds of badge time, then checks that the
    ...    edges of the LED recorded since Watch LED hold the pattern, ${cycles} times in a row,
    ...    each step within ${LED_STEP_TOLERANCE} ms (pattern syntax in led_pattern.py). The badge
    ...    must be powered up.
    [Arguments]    ${led}    ${pattern}    ${seconds}    ${cycles}=1
    ${edges}=    Run The Badge And Save The LED Edges    ${led}    ${seconds}
    ${report}=    LED Pattern Should Be Found    ${edges}    ${pattern}    ${cycles}
    ...    ${LED_STEP_TOLERANCE}
    Log    ${report}

LED Should Show Only Pattern
    [Documentation]    Like LED Should Show Pattern, and the edges since Watch LED hold nothing
    ...    else: the pattern starts at the first edge and no edge follows its end.
    [Arguments]    ${led}    ${pattern}    ${seconds}    ${cycles}=1
    ${edges}=    Run The Badge And Save The LED Edges    ${led}    ${seconds}
    ${report}=    LED Pattern Should Be Found    ${edges}    ${pattern}    ${cycles}
    ...    ${LED_STEP_TOLERANCE}    alone=${True}
    Log    ${report}

LED Should Stay Off
    [Documentation]    The LED is off now and stays off for the given seconds of badge time.
    ...    Watches the LED anew.
    [Arguments]    ${led}    ${seconds}
    LED Should Stay    ${led}    ${False}    ${seconds}

LED Should Stay On
    [Documentation]    The LED is lit now and stays lit for the given seconds of badge time.
    ...    Watches the LED anew.
    [Arguments]    ${led}    ${seconds}
    LED Should Stay    ${led}    ${True}    ${seconds}

LED Should Stay
    [Documentation]    The LED has the level now and keeps it for the given seconds of badge time.
    [Arguments]    ${led}    ${lit}    ${seconds}
    ${lit_now}=    LED Is Lit    ${led}
    Should Be Equal    ${lit_now}    ${lit}    ${led} lit: ${lit_now}, expected ${lit}
    Watch LED    ${led}
    ${edges}=    Run The Badge And Save The LED Edges    ${led}    ${seconds}
    LED Should Not Have Changed    ${edges}

Record The LED At The Start Of The Application
    [Documentation]    From now on, a CPU hook at the reset entry of the application (z_arm_reset)
    ...    records the level of the LED each time the application starts, in a file of the test:
    ...    the level that MCUboot leaves when it starts the application.
    [Arguments]    ${led}
    ${peripheral}=    LED Peripheral    ${led}
    ${levels}=    LED Levels At The Start Of The Application    ${led}
    Remove File    ${levels}
    Inject At Function    z_arm_reset
    ...    levels = open(r'${levels}', 'a')
    ...    levels.write('1' if machine['${peripheral}'].State else '0')
    ...    levels.close()

LED Should Have Been Off At The Start Of The Application
    [Documentation]    The application has started since Record The LED At The Start Of The
    ...    Application, each time with the LED off.
    [Arguments]    ${led}
    ${levels}=    LED Levels At The Start Of The Application    ${led}
    File Should Exist    ${levels}    The application has not started
    ${recorded}=    Get File    ${levels}
    Should Not Contain    ${recorded}    1    ${led} was lit when the application started

LED Levels At The Start Of The Application
    [Documentation]    File of the test where Record The LED At The Start Of The Application
    ...    writes the levels of the LED, one character per start: 1 when lit.
    [Arguments]    ${led}
    # Monitor paths cannot hold spaces
    ${test_file}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${directory}=    Set Variable    ${OUTPUT DIR}/${led.lower()}-at-application-start
    Create Directory    ${directory}
    RETURN    ${directory}/${test_file}.txt

Run The Badge And Save The LED Edges
    [Documentation]    Runs the badge for the given seconds of badge time, saves the edges of the
    ...    LED recorded since Watch LED with the machine paused, and returns the file.
    [Arguments]    ${led}    ${seconds}
    Should Be True    ${BADGE_POWERED}    Power up the badge before watching ${led}
    ${peripheral}=    LED Peripheral    ${led}
    # Monitor paths cannot hold spaces
    ${test_file}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${directory}=    Set Variable    ${OUTPUT DIR}/${led.lower()}-edges
    ${edges}=    Set Variable    ${directory}/${test_file}.txt
    Create Directory    ${directory}
    Execute Command    pause
    Execute Command    emulation RunFor "${seconds}"
    Execute Command    led_save "${peripheral}" "${edges}"
    Start Emulation
    RETURN    ${edges}

Watch The Boot Milestones
    [Documentation]    Records the boot milestones from now on, forgetting those recorded before:
    ...    the virtual time and the executed instructions at each entry of the CPU into the
    ...    functions of ${BOOT_MILESTONE_FUNCTIONS}, in the images of the boot chain build, and at
    ...    each edge of LED-2 (renode/boot_timing.py). After Prepare The Badge With The Boot Chain,
    ...    before power-up, or again before a reset: the records of the first boot are forgotten.
    ${led}=    LED Peripheral    LED-2
    Execute Command    boot_timing_watch "${led}" "LED-2"
    FOR    ${milestone}    IN    @{BOOT_MILESTONE_FUNCTIONS}
        ${image}    ${function}=    Evaluate    $milestone.split(".")
        ${address}=    Function Address    ${function}    ${BOOT_CHAIN}/${image}/zephyr/zephyr.elf
        Execute Command    boot_timing_mark "${milestone}" ${address}
    END

Measure The Boot Time
    [Documentation]    Runs the badge for the given seconds of badge time, then estimates the
    ...    boot time of the hardware from the milestones recorded since Watch The Boot Milestones:
    ...    from the reset to the first lit step of LED-2, shown by the application in its Run state
    ...    (until=application) or by MCUboot (until=recovery mode). Writes the report of the
    ...    segments to ${OUTPUT DIR}/boot-latency/<test>.md, and returns the estimate in
    ...    milliseconds (tests/system/resources/boot_timing.py). The badge must be powered up.
    [Arguments]    ${until}    ${seconds}
    Should Be True    ${BADGE_POWERED}    Power up the badge before measuring its boot
    IF    "${until}" == "application"
        ${milestones}=    Set Variable    ${APPLICATION_BOOT_MILESTONES}
    ELSE IF    "${until}" == "recovery mode"
        ${milestones}=    Set Variable    ${RECOVERY_BOOT_MILESTONES}
    ELSE
        Fail    Unknown end of the boot: ${until}
    END
    # Monitor paths cannot hold spaces
    ${test_file}=    Evaluate    $TEST_NAME.replace(" ", "_")
    ${directory}=    Set Variable    ${OUTPUT DIR}/boot-latency
    Create Directory    ${directory}
    Execute Command    pause
    Execute Command    emulation RunFor "${seconds}"
    Execute Command    boot_timing_save "${directory}/${test_file}.txt"
    Start Emulation
    ${estimate_ms}=    Boot Time Report    ${directory}/${test_file}.txt    ${milestones}
    ...    ${directory}/${test_file}.md    ${TEST_NAME}
    ${report}=    Get File    ${directory}/${test_file}.md
    Log    ${report}
    RETURN    ${estimate_ms}

Set The Boot Mode To The Bootloader
    [Documentation]    Sets the boot mode as the application does before it reboots for the
    ...    bootloader. The badge must be powered off: MCUboot reads it at power-up.
    Should Not Be True    ${BADGE_POWERED}    Power down the badge before setting the boot mode
    Execute Command    sysbus WriteDoubleWord ${BOOT_MODE_REGISTER} ${BOOT_MODE_BOOTLOADER}

Boot Mode Should Request The Bootloader
    [Documentation]    The boot mode asks MCUboot for recovery mode at the next boot.
    ${mode}=    Read Register    ${BOOT_MODE_REGISTER}
    Should Be Equal As Integers    ${mode}    ${BOOT_MODE_BOOTLOADER}
    ...    The boot mode does not request the bootloader

Boot Mode Should Be Normal
    [Documentation]    The boot mode does not request the bootloader: cleared, or never set.
    ${mode}=    Read Register    ${BOOT_MODE_REGISTER}
    Should Be Equal As Integers    ${mode}    ${BOOT_MODE_NORMAL}
    ...    The boot mode still requests the bootloader

NFC Tag Should Be In Low Power Down
    [Documentation]    The ST25DV model sees its low-power-down input high.
    ${state}=    Execute Command    ${NFC_TAG} LowPowerDown
    Should Be Equal    ${state.strip()}    True    The NFC tag is not in low power down

Make The Secure Element Stop Answering
    [Documentation]    The STSAFE-A120 model does not acknowledge the next transfers, as after a
    ...    bus fault: every command fails.
    Execute Command    ${SECURE_ELEMENT} RefuseNextTransfers ${SECURE_ELEMENT_REFUSED_TRANSFERS}

Make The Secure Element Answer Again
    [Documentation]    The STSAFE-A120 model acknowledges the transfers again.
    Execute Command    ${SECURE_ELEMENT} RefuseNextTransfers 0

Update Report Should Be Clear
    [Documentation]    The update report of MCUboot holds no report: never written, or read and
    ...    cleared by the application.
    ${report}=    Read Register    ${UPDATE_REPORT_REGISTER}
    Should Be Equal As Integers    ${report}    ${UPDATE_REPORT_NONE}
    ...    The update report of MCUboot is not cleared

Corrupt The Settings Storage
    [Documentation]    Writes 0 over every byte of the settings storage, as a storage whose content
    ...    is lost: NVS does not mount it. The storage memory of the flash model is written
    ...    directly, as an erase writes it. The badge must be powered off.
    Should Not Be True    ${BADGE_POWERED}    Power down the badge before corrupting its storage
    ${size}=    Evaluate    ${SETTINGS_STORAGE_PAGES} * ${FLASH_PAGE_SIZE}
    Execute Command    sysbus.flash_settings_storage SetRange 0 ${size} 0

Settings Storage Should Still Be Corrupted
    [Documentation]    Nothing wrote or erased the settings storage since Corrupt The Settings
    ...    Storage: the first and the last word of each page, where NVS writes its data and its
    ...    entries, still read 0, and an erase would have set them to 0xFFFFFFFF.
    FOR    ${page}    IN RANGE    ${SETTINGS_STORAGE_PAGES}
        ${start}=    Evaluate    ${SETTINGS_STORAGE_START} + ${page} * ${FLASH_PAGE_SIZE}
        ${first}=    Read Register    ${start}
        ${last}=    Read Register    ${start} + ${FLASH_PAGE_SIZE} - ${FLASH_WORD_SIZE}
        Should Be Equal As Integers    ${first}    0    Page ${page} of the settings storage changed
        Should Be Equal As Integers    ${last}    0    Page ${page} of the settings storage changed
    END

Secure Element Should Be Powered Off
    [Documentation]    The STSAFE-A120 model sees its supply switched off.
    ${state}=    Execute Command    ${SECURE_ELEMENT} Powered
    Should Be Equal    ${state.strip()}    False    The secure element is powered

Badge Should Be In System OFF
    [Documentation]    The firmware wrote POWER.SYSTEMOFF (Renode stores it, the CPU keeps
    ...    running). The machine runs to a synchronisation point first, so that the firmware has
    ...    written it.
    Execute Command    pause
    Execute Command    emulation RunFor "${SYNCHRONISATION_TIME}"
    ${system_off}=    Read Register    ${POWER_SYSTEMOFF}
    Start Emulation
    Should Be Equal As Integers    ${system_off}    1    The badge is not in System OFF

Wake-Up Sources Should Be Armed For System OFF
    [Documentation]    The badge is in System OFF, with the sense mechanism of BOOT and USER armed
    ...    at their low level and that of NFC_INT at its high level (PIN_CNF.SENSE).
    Badge Should Be In System OFF
    Pin Should Sense    ${BOOT_PIN}    ${PIN_CNF_SENSE_LOW}    BOOT
    Pin Should Sense    ${USER_PIN}    ${PIN_CNF_SENSE_LOW}    USER
    Pin Should Sense    ${NFC_INTERRUPT_PIN}    ${PIN_CNF_SENSE_HIGH}    NFC_INT

Pin Should Sense
    [Documentation]    The SENSE field of the PIN_CNF register of a P0 pin has the value.
    [Arguments]    ${pin}    ${sense}    ${name}
    ${configuration}=    Read Register    ${GPIO0_PIN_CNF} + ${PIN_CNF_STRIDE} * ${pin}
    ${field}=    Evaluate    (${configuration} >> ${PIN_CNF_SENSE_SHIFT}) & ${PIN_CNF_SENSE_MASK}
    Should Be Equal As Integers    ${field}    ${sense}    ${name} is not armed to wake the badge

Flash Region Should Be Write Protected
    [Documentation]    Checks that an ACL region covers exactly the flash region and disables
    ...    writes. Renode stores the ACL configuration but does not enforce it.
    [Arguments]    ${start}    ${size}
    FOR    ${region}    IN RANGE    ${ACL_REGION_COUNT}
        ${offset}=    Evaluate    ${region} * ${ACL_REGION_STRIDE}
        ${address}=    Read Register    ${ACL_REGION_ADDRESS} + ${offset}
        ${length}=    Read Register    ${ACL_REGION_SIZE} + ${offset}
        ${permission}=    Read Register    ${ACL_REGION_PERMISSION} + ${offset}
        IF    ${address} == ${start} and ${length} == ${size}
            Should Be True    ${permission} & ${ACL_PERMISSION_WRITE_DISABLE}
            ...    ACL region ${region} covers the flash region but allows writes
            RETURN
        END
    END
    Fail    No ACL region covers ${size} bytes at ${start}

Security Counter Should Be
    [Documentation]    Checks the slots of the security counter: the values stored, in order. Without
    ...    a value, the counter was never written.
    [Arguments]    @{values}
    Monotonic Store Should Hold    ${SECURITY_COUNTER_START}    security counter    @{values}

Key Revocation Should Be
    [Documentation]    Checks the slots of the first valid key of MCUboot: the index stored by each
    ...    revocation, in order. Without a value, no key was revoked.
    [Arguments]    @{values}
    Monotonic Store Should Hold    ${KEY_REVOCATION_START}    key revocation    @{values}

Monotonic Store Should Hold
    [Documentation]    Checks the slots of a monotonic store of MCUboot: one written slot per value,
    ...    in order, each with the value and its complement, then an erased slot. Without a value,
    ...    the first slot is erased: the store was never written.
    [Arguments]    ${store_start}    ${store_name}    @{values}
    FOR    ${slot}    ${value}    IN ENUMERATE    @{values}
        ${start}=    Evaluate    ${store_start} + ${slot} * ${MONOTONIC_STORE_SLOT_SIZE}
        ${stored}=    Read Register    ${start}
        ${complement}=    Read Register    ${start} + ${MONOTONIC_STORE_COMPLEMENT_OFFSET}
        Should Be Equal As Integers    ${stored}    ${value}    slot ${slot} of the ${store_name}
        ${expected_complement}=    Evaluate    ${value} ^ ${ERASED_WORD}
        Should Be Equal As Integers    ${complement}    ${expected_complement}
        ...    complement of slot ${slot} of the ${store_name}
    END
    ${count}=    Get Length    ${values}
    ${start}=    Evaluate    ${store_start} + ${count} * ${MONOTONIC_STORE_SLOT_SIZE}
    ${first_word}=    Read Register    ${start}
    ${second_word}=    Read Register    ${start} + ${MONOTONIC_STORE_COMPLEMENT_OFFSET}
    Should Be Equal As Integers    ${first_word}    ${ERASED_WORD}
    ...    slot ${count} of the ${store_name} is written
    Should Be Equal As Integers    ${second_word}    ${ERASED_WORD}
    ...    slot ${count} of the ${store_name} is written

Read Register
    [Arguments]    ${address_expression}
    ${address}=    Evaluate    hex(${address_expression})
    ${value}=    Execute Command    sysbus ReadDoubleWord ${address}
    ${value}=    Convert To Integer    ${value.strip()}
    RETURN    ${value}
