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
...                 powered off in between. Prepare The Badge programs the application alone
...                 - Prepare The Badge With The Boot Chain: test setup that programs the merged
...                 image of the debug or release build instead: b0, MCUboot and the application
...                 - Prepare The Badge For Serial Recovery: test setup that programs a boot
...                 chain whose MCUboot serves serial recovery to the test bench (on Renode, a test
...                 build over a UART instead of USB)
...                 - Send To Serial Recovery: an smpmgr command to MCUboot in recovery mode,
...                 returns its output
...                 - Serial Recovery Test Image: path of an upload image of
...                 make_boot_test_images.py
...                 - Prepare The Badge With A Test Image: test setup that programs a test image
...                 built for the board (Ztest suites) instead of the application
...                 - Program Boot Test Image: one of the images of make_boot_test_images.py over
...                 the flash, the badge powered off
...                 - Import Boot Test Image Versions: the versions of those images as suite
...                 variables (see the script), in the suite setup: of the boot chain, or with the
...                 argument serial recovery, of the serial recovery build
...                 - Set Hardware Revision Straps: revision read by the firmware, set before
...                 power-up
...                 - Connect USB Power, Disconnect USB Power: plug and unplug the USB cable,
...                 before power-up or while the badge runs
...                 - Start Charging, Finish Charging: the charger reports a charge in progress,
...                 or the charge complete; meaningful with USB power
...                 - Make The Charger Report A Fault: the charger blinks its status output at
...                 1 Hz, as on a fault, for the given seconds of badge time, then reports the
...                 charge complete
...                 - Power Up The Badge, Power Down The Badge: power applied and removed; the
...                 RAM loses its content while the badge is powered down
...                 - Press The Reset Button: the RESET switch pressed and released while the
...                 badge is powered: a pin reset
...                 - Let The Badge Run: the badge runs for the given seconds of badge time
...                 - Skip The Time While The Badge Sleeps: while the processor sleeps, the
...                 time jumps to its next timer, for the tests that wait for long timers. Set
...                 before power-up; nothing on a backend that runs in real time
...                 - Press Button: a button (BOOT or USER) pressed, held and released, one or more
...                 times, with the timing given in seconds of badge time; a whole gesture is
...                 one call. The application must have started
...                 - Hold Button, Release Button: a button kept pressed until its release;
...                 before power-up, pressed when the badge starts
...                 - Bring An NFC Reader Near The Badge, Take The NFC Reader Away: the field of
...                 an NFC reader at the antenna of the tag
...                 - Move An NFC Reader Past The Badge: the field of a reader appears and
...                 disappears, one or more times, with the timing given in seconds of badge time;
...                 a whole pass is one call
...                 - Make The NFC Reader Hold The Tag, Make The NFC Reader Release The Tag: the
...                 reader keeps the RF interface of the tag busy, so that the tag acknowledges no
...                 I2C transfer, until it releases it; before or after power-up
...                 - Write The Tag Over NFC, Read The Tag Over NFC: blocks of the user memory of
...                 the tag written and read by the reader, bytes in hexadecimal
...                 - NFC Interrupt Should Have Pulsed: number of pulses of the tag on NFC_INT
...                 since the badge was prepared
...                 - Log Should Show: a line of the debug image log, in order
...                 - Pause The Badge At The Log Line, Resume The Badge: like Log Should Show,
...                 and the badge stops at that line until it resumes, for a change of the test
...                 bench at a precise step of the firmware
...                 - Log Line Values: the values that a regular expression captures from the next
...                 log line that it matches
...                 - Log Should Not Show: no such line within the given time
...                 - Console Should Stay Silent: nothing written on the console within the time
...                 - Application Should Be Running: the application runs, checked without the log
...                 - Bootloader Should Be Running: MCUboot runs, checked at once, without the log
...                 - LED keywords: the LED is the first argument, LED-2 (System Status) or LED-3
...                 (USB Session)
...                 - LED Should Be On, LED Should Be Off: the LED lit or off now
...                 - LED Should Turn On: the LED lit within the given seconds of badge time
...                 - Watch LED: the edges of the LED recorded from now on, with their badge time
...                 - LED Should Show Pattern: the badge runs for the given seconds of badge time,
...                 then the edges since Watch LED hold the pattern (led_pattern.py), the given
...                 number of cycles in a row, each step within the tolerance of the backend
...                 - LED Should Show Only Pattern: as LED Should Show Pattern, and the edges hold
...                 nothing else: the pattern from the first edge, no edge after its end
...                 - LED Should Stay Off, LED Should Stay On: the LED keeps its level for the
...                 given seconds of badge time; the LED is watched anew
...                 - Set The Boot Mode To The Bootloader: the boot mode left by a bootloader
...                 request of the application, set before power-up
...                 - Boot Mode Should Request The Bootloader, Boot Mode Should Be Normal: the boot
...                 mode that MCUboot reads at the next boot
...                 - NFC Tag Should Be In Low Power Down, Secure Element Should Be Powered Off:
...                 the idle state of the I2C devices
...                 - Make The Secure Element Stop Answering, Make The Secure Element Answer
...                 Again: the secure element does not acknowledge its transfers, or does again
...                 - Corrupt The Settings Storage: every byte of the settings storage set to 0,
...                 a content that does not mount; the badge powered off
...                 - Settings Storage Should Still Be Corrupted: nothing wrote or erased the
...                 settings storage since it was corrupted
...                 - Badge Should Be In System OFF: the firmware turned the badge off
...                 - Wake-Up Sources Should Be Armed For System OFF: the badge is in System OFF,
...                 with BOOT, USER and NFC_INT armed to wake it
...                 - Flash Region Should Be Write Protected: start address and size, in bytes
...                 - Security Counter Should Be: the values stored in the security counter of
...                 MCUboot, in order: none when it was never written
...                 - Key Revocation Should Be: the index of the first valid key stored by each
...                 key revocation of MCUboot, in order: none when no key was revoked
...                 - Make A Module Hang, Make A Module Fault: from the next start of the module
...                 on, at every boot, its init function spins forever, or writes through a null
...                 pointer, until Stop Injecting Faults; Stop The Supervisor: the supervisor
...                 stops, as if it hung, for this boot only. The badge itself holds no test code
...                 - Record The LED At The Start Of The Application, LED Should Have Been Off At
...                 The Start Of The Application: the level of the LED that MCUboot leaves each
...                 time it starts the application, read at the reset entry of the application
...                 - Update Report Should Be Clear: the report of MCUboot to the application holds
...                 nothing, never written or read and cleared by the application
...                 - Watch The Boot Milestones: the milestones of the boot recorded from now on,
...                 with their badge time, those recorded before forgotten; before power-up or a
...                 reset. On Renode, the entries into b0, MCUboot and the application, their
...                 verification steps, and the edges of LED-2
...                 - Measure The Boot Time: the badge runs for the given seconds of badge time,
...                 then returns the boot time of the hardware in milliseconds, from the reset to
...                 the first lit step of LED-2: by the application in its Run state
...                 (until=application) or by MCUboot (until=recovery mode). Writes its report to
...                 the output directory. On Renode, an estimate (boot_timing.py)
Resource            ../backends/${BACKEND}/${BACKEND}.resource


*** Variables ***
${BACKEND}          renode
