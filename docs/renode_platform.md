# Renode platform

Renode runs the unmodified `tessera/nrf52840` build on an emulated nRF52840, so the virtual
system tests (L3, [tests/README.md](../tests/README.md)) exercise the same binary as the badge.
This document describes the Tessera platform for Renode, how to run it, and what Renode does and
does not model.

| Item | Value |
|------|-------|
| Renode | 1.17.0, installed in the [development container](development_container.md) |
| Platform | `renode/tessera.repl`, built on Renode's `platforms/cpus/nrf52840.repl`; `renode/tessera_boot_chain.repl` for the signed boot chain |
| Scripts | `renode/tessera_platform.resc` (machine), `renode/tessera_application.resc` (application image), `renode/tessera_boot_chain.resc` (merged image: b0, MCUboot, application) |
| Peripheral models | `renode/models/` (Python and C#) |
| Platform self-test | `renode/tests/tessera_platform.robot` |

---

## 1. Files

| File | Contents |
|------|----------|
| `renode/tessera.repl` | Platform description: the Renode nRF52840 plus the UICR memory, the relocated clock model, the USBD model, the TWIM models in place of the TWI ones, the UARTE models in place of the UART ones, the WDT model in place of Renode's, the flash split at the settings partition, the LEDs and the board inputs |
| `renode/tessera_boot_chain.repl` | `tessera.repl` with the flash also split at the b0 provision data page |
| `renode/tessera_platform.resc` | Compiles the C# peripheral models, creates the machine, adds the Python peripheral models and the FICR values, loads the flash state and defines the board macros. Included by the image scripts |
| `renode/tessera_application.resc` | Programs an application built without bootloaders (`--no-sysbuild`) |
| `renode/tessera_boot_chain.resc` | Programs the merged image of a sysbuild build: b0, provision data, MCUboot S0 and S1, signed application |
| `renode/models/nrf52840_power.py` | POWER peripheral model (VBUS, retention registers, reset reasons) |
| `renode/models/nrf52840_nvmc.py` | NVMC peripheral model (page erase) |
| `renode/models/nrf52840_flash_nor.py` | Flash model of the data partitions: a write only clears bits |
| `renode/models/nrf52840_twim/` | TWIM model (C#): the I2C master with EasyDMA, and its fidelity sheet (`README.md`) |
| `renode/models/nrf52840_uarte/` | UARTE model (C#): Renode's UART model with the reception into a full buffer corrected, and its fidelity sheet (`README.md`) |
| `renode/models/nrf52840_wdt/` | WDT model (C#): the watchdog timer, which keeps counting across a soft reset, and its fidelity sheet (`README.md`) |
| `renode/models/st25dv/` | ST25DV model (C#): the NFC tag on the I2C bus A, and its fidelity sheet (`README.md`) |
| `renode/models/stsafe_a120/` | STSAFE-A120 model (C#): the secure element on the I2C bus B, and its fidelity sheet (`README.md`) |
| `renode/flash_state.py` | Monitor commands that keep the flash and the UICR in files, and erase flash pages |
| `renode/board_inputs.py` | Monitor commands that drive the external inputs and keep them across resets |
| `renode/led_recorder.py` | Monitor commands that record the edges of an LED with their virtual time |
| `renode/boot_timing.py` | Monitor commands that record the boot milestones: the virtual time and the executed instructions at functions of the images and at the edges of an LED |
| `renode/tests/tessera_platform.robot` | Self-test of the platform: wiring, models and flash files |

The Python files run in Renode's IronPython 2.7 engine, not in the host Python. A Python
peripheral is a memory-mapped peripheral only: the models that sit on a bus, such as I2C, or that
need precise virtual time are written in C# instead (`docs/coding_standard.md` §4.5).

The C# models are compiled by Renode when `tessera_platform.resc` includes them, before it loads
the platform description that names their types. Renode keeps the compiled assembly, so including
them again, as each test of a suite does when it creates its machine, costs nothing. Their types
are in the namespace `Antmicro.Renode.Peripherals.<class>` (`I2C.NRF52840_TWIM`): a platform
description finds peripheral types under `Antmicro.Renode.Peripherals` only. Their timing runs in
scheduled actions of the machine, which see the exact virtual time: a register access made by the
CPU sees the time of the last synchronisation point, up to one quantum (100 µs) earlier.

## 2. Running

Every command runs from the repository root, in the development container or with Renode
installed natively.

```bash
west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
renode renode/tessera_application.resc
```

Then type `start` in the monitor. The UART analyzer window shows the console. Without a display,
add `--disable-xwt --console` and read the UART with `sysbus.uarte0 CreateFileBackend @<file>`.

The signed boot chain, from a sysbuild build:

```bash
west build -b tessera/nrf52840 -d build/tessera app
renode renode/tessera_boot_chain.resc
```

More hex files, for example the boot test images of `scripts/make_boot_test_images.py`, can
be programmed over the merged image with `sysbus LoadHEX @<file>` before `start`.

Script variables, set before the `include` (or on the command line with `-e`) to override them:

| Variable | Default | Use |
|----------|---------|-----|
| `$bin` | `build/renode/zephyr/zephyr.elf` | Application ELF (`tessera_application.resc`) |
| `$hex` | `build/tessera/merged_tessera_nrf52840.hex` | Merged image (`tessera_boot_chain.resc`) |
| `$state_directory` | `build/renode-state/` | Files that hold the flash and the UICR |
| `$platform_description` | `renode/tessera.repl` | Platform; `tessera_boot_chain.resc` sets `tessera_boot_chain.repl` |

The platform self-test, alone or with the system suites (`scripts/run_renode_tests.sh --help`):

```bash
scripts/run_renode_tests.sh renode/tests/tessera_platform.robot
scripts/run_renode_tests.sh
```

By hand, from the directory that receives the results:

```bash
mkdir -p build/renode-tests && cd build/renode-tests
renode-test ../../renode/tests/tessera_platform.robot
```

The results go to the current directory: the portable `renode-test` launcher appends its own
`-r $(pwd)` after the user arguments, so `-r` has no effect.

## 3. Board model

The board devices follow `boards/tessera/tessera_nrf52840.dts`. A pin change in the devicetree
must be applied to `renode/tessera.repl` and to the pin variables of
`renode/tests/tessera_platform.robot`.

| Signal | Pin | Renode model | Driven by |
|--------|-----|--------------|-----------|
| LED-2 System Status | P0.23 | `sysbus.gpio0.sys_led`, active high; edges recorded by `led_watch` (§3.2) | Firmware |
| LED-3 USB Session | P0.19 | `sysbus.gpio0.usb_led`, active high; edges recorded by `led_watch` (§3.2) | Firmware |
| BOOT microswitch | P0.25 | `sysbus.gpio0.boot_button`, low when pressed | `board_input "boot_button"` |
| USER microswitch | P0.27 | `sysbus.gpio0.user_button`, low when pressed | `board_input "user_button"` |
| CHG_STAT | P0.4 | `sysbus.gpio0.charger_status`, low when charging; the firmware samples it while VBUS is present | `board_input "charger_status"`, charger keywords |
| CHG_PG | P0.13 | `sysbus.gpio0.charger_power_good`, low when power is good; the firmware reads it at start-up and samples it while VBUS is present | `board_input "charger_power_good"`, `usb_connect` |
| HW_VER_0, HW_VER_1, HW_VER_2 | P0.29, P0.28, P0.30 | `sysbus.gpio0.hardware_version_0` … `_2`, low by default (revision 0) | `board_input "hardware_version_<n>"` |
| VBUS | — | POWER model | `board_input "vbus"` |
| Debug UART | P0.22 TX, P0.20 RX | `sysbus.uarte0` | Firmware, monitor |
| NFC_LOW_PWR (ST25DV LPD) | P0.15 | `sysbus.twim0.st25dv` reads it: low power down while high | Firmware |
| NFC_INT (ST25DV GPO) | P0.31 | Driven by `sysbus.twim0.st25dv`, active high pulses | NFC reader keywords (§5.8) |
| SEC_PW_CTRL (STSAFE-A120 supply switch) | P0.17 | `sysbus.twim1.stsafe` reads it: supply on while low, off while undriven (gate pull-up) | Firmware |
| SEC_RST (STSAFE-A120 RESET) | P0.08 | `sysbus.twim1.stsafe` reads it: in reset while low or undriven (pull-down) | Firmware |

The charger outputs, the straps and the switch have no Renode device model: they use the Button
model, which drives a GPIO input with two levels.

### 3.1 External inputs

```
board_input "<input>" "<asserted|released>"
```

`asserted` is the active state of the signal: pressed, charging, power good, strap reading 1, USB
connected. Quote both arguments: the monitor reads a bare word that matches a peripheral name
(`boot_button`) as the peripheral itself.

On the badge these inputs come from outside the SoC, so a reset does not change them: a button can
be held through a reset and the charger keeps its outputs. Renode releases every Button model when
the machine resets. `board_input` remembers each level and the `reset` macro applies them again
before the firmware runs.

Input changes made from the monitor take effect at the next synchronisation point of the
emulation. With the machine paused, run it briefly (`emulation RunFor "0.001"`) before reading
the GPIO registers.

The system tests press BOOT and USER with the keywords `Press Button`, `Hold Button` and
`Release Button` (`tests/system/backends/renode/renode.resource`). They pause the machine and run
it for the times of the presses (`emulation RunFor`), so that a gesture has the same timing in
virtual time whatever the speed of the host. Before a press they prime the button: see the GPIOTE
row of §6.

`Pause The Badge At The Log Line` waits for a log line with `Wait For Line On Uart` and
`pauseEmulation=True`: the machine stops at that line, before the firmware goes on, and the test
changes an input, such as the hardware-revision straps, at a precise step. `Resume The Badge`
starts the emulation again.

Board macros (`runMacro $<name>`):

| Macro | Effect |
|-------|--------|
| `usb_connect` | VBUS connected and CHG_PG asserted, as the BQ25170 does when USB power arrives |
| `usb_disconnect` | VBUS removed and CHG_PG released |
| `charger_charging`, `charger_not_charging` | CHG_STAT asserted or released |
| `save_flash_state` | Writes the flash and the UICR to their files |

### 3.2 LED edges

```
led_watch "<led>"
led_save "<led>" "<file>"
```

`led_watch` records the edges of an LED from then on, forgetting the earlier ones; `led_save` writes
them, one per line: `<time_us> <level>`, the virtual time of the machine in microseconds and the new
level, `1` when lit. The LED model reports changes only, so a write of the level the LED already has
is no edge. The time is that of the machine (`ElapsedVirtualTime`), so the edges keep their spacing
when the time skips ahead while the processor sleeps (`emulation SetGlobalAdvanceImmediately true`).
Save the edges with the machine paused.

The LED tester of Renode (`Assert LED Is Blinking`, `Assert LED Duty Cycle`) checks a regular
blink only. The LED-2 patterns have steps of different lengths and one-shots, so the system tests
compare the recorded edges with the expected steps instead. The LED keywords take the LED as their
first argument, `LED-2` or `LED-3`, which `${LED_PERIPHERALS}` maps to its peripheral:
`Watch LED    LED-2` starts the recording, `LED Should Show Pattern` runs the badge, saves the
edges and looks for the pattern, the given number of cycles in a row (pattern syntax and matching
in `tests/system/resources/led_pattern.py`). `LED Should Show Only Pattern` also requires the
pattern from the first edge and no edge after its end: one one-shot and nothing else
(`tests/system/nfc/nfc_events.robot`). `LED Should Stay Off` and `LED Should Stay On` check
that an LED keeps its level: `tests/system/led/led_usb_session.robot` checks so that LED-3 stays off
without a token session, as the platform has no USB host to open one. The edges of each test go to
`build/renode-tests/led-2-edges/` or `led-3-edges/`, one file per test.

Each step must last its time within 2 ms (`${LED_STEP_TOLERANCE}`). The firmware sets each step at
an absolute deadline on the 32768 Hz RTC, so a step is off by one tick (31 µs) at most; the larger
errors come from the threads of higher priority that delay the LED queue. Measured with the debug
image: from 0.1 µs to 0.84 ms per step, the largest while the services start.

### 3.3 Boot milestones

```
boot_timing_watch "<led>" "<name>"
boot_timing_mark "<name>" <address>
boot_timing_save "<file>"
```

`boot_timing_watch` forgets the earlier records and records the edges of the LED under the name;
`boot_timing_mark` adds a CPU hook at an address, the entry of a function without its Thumb bit,
that records each entry of the CPU; `boot_timing_save` writes the speed of the CPU
(`PerformanceInMips`), then one record per line: `<time_us> <instructions> <name> <value>`, the
virtual time, the instructions executed since the last reset of the machine, and R0 at a function
(its first argument) or the new level of the LED. The hooks and the LED handler stay across the
resets of the machine; on the same machine a second `boot_timing_watch` only forgets the records,
and a second hook at an address is not added.

`Watch The Boot Milestones` hooks the functions of b0, MCUboot and the application of the boot
chain build (addresses read from their ELF files with `nm`, as `Function Address` does) and LED-2,
and `Measure The Boot Time` estimates the boot time of the hardware from the records
(`tests/system/resources/boot_timing.py`). Renode runs the instructions at 100 MIPS and gives no
time to the flash or the crystal; the method, its constants and the results are in
[boot_latency.md](boot_latency.md). The CPU starts executing about 0.3 ms after power-up: the hook
at the reset entry of b0 fires a few times before, without instructions.

## 4. Flash state

Every non-volatile memory of the SoC is kept in a file, so its content survives between Renode
sessions as it does on a chip:

| File | Memory | Size |
|------|--------|------|
| `flash.bin` | Internal flash, `0x00000000`, assembled from the flash memories of the platform (§5.4) | 1 MB |
| `uicr.bin` | UICR, `0x10001000` | 4 KB |

- **Load:** `tessera_platform.resc` loads both files from `$state_directory`. A missing file
  means the memory is erased (every byte `0xFF`), as on a new chip.
- **Program:** the image script then loads the image over the flash, like `west flash`. Only
  the image segments are written: the settings partitions and the rest of the flash keep their
  content. `tessera_boot_chain.resc` first erases the b0 provision data page (`flash_erase`), as
  a programmer erases the pages it writes: the page has the flash model, where a write only
  clears bits. Firmware resets do not reprogram the image.
- **Save:** both files are written on every reset of the firmware (the `reset` macro) and by the
  `save_flash_state` macro. Run it before quitting to keep the changes made since the last reset.

Delete the directory to start from an erased chip. Each test of the platform self-test uses its
own directory under the results directory.

On an erased chip the firmware programs the UICR itself on its first boot (`NFCPINS` for
`nfct-pins-as-gpios`, `PSELRESET` for `gpio-as-nreset`) and resets twice to apply it, as the
badge does after its first programming. The boot banner therefore appears after two resets.

## 5. Peripheral models

Renode's nRF52840 platform models the CPU, RAM, flash, UARTE, the legacy TWI (without EasyDMA),
SPI, GPIO, GPIOTE, RTC, TIMER, WDT, RADIO, ECB, RNG, PPI, EGU, I2S and PDM. The Tessera platform
adds the models below, some FICR values (§5.5) and Renode's own USBD model, which its nRF52840
platform leaves out (§5.6), corrects the reception of the UARTE model (§5.10) and replaces its WDT
model (§5.11).

### 5.1 UICR

A 4 KB memory at `0x10001000`, instead of the read-only register stubs of the SVD file. Without
it the firmware never sees its own UICR writes and resets forever.

### 5.2 POWER (`nrf52840_power.py`)

The POWER and CLOCK peripherals share the page at `0x40000000`. Renode's clock model owns the
whole page and ignores the POWER registers. `tessera.repl` moves the clock model to `0x4F000000`
and the POWER model is registered on the page: it handles the POWER registers and forwards every
other offset to the clock model.

| Function | Behaviour |
|----------|-----------|
| `USBREGSTATUS` | `VBUSDETECT` and `OUTPUTRDY` follow the VBUS input |
| `USBDETECTED`, `USBREMOVED`, `USBPWRRDY` events | Raised when VBUS changes. `USBPWRRDY` follows `USBDETECTED` immediately. A reset with VBUS connected raises `USBDETECTED` and `USBPWRRDY` again, as on the SoC, so the firmware sees a cable that was plugged in before it started: Renode also resets the machine when the emulation starts |
| `INTENSET`, `INTENCLR` | Shared with CLOCK: the POWER bits are kept here, the CLOCK bits are forwarded |
| `POWER_CLOCK` interrupt | Pended on the NVIC when an event is raised and enabled |
| `GPREGRET`, `GPREGRET2` | Kept across a soft reset and cleared by a watchdog, pin or power-on reset, as on the SoC. The boot mode (`zephyr,boot-mode`) uses `GPREGRET`, devicetree node `gpregret1`; the update report of MCUboot uses `GPREGRET2`, node `update_report` |
| `RESETREAS` | `DOG` after a reset by the WDT model (§5.11), `RESETPIN` after a pin reset, 0 after a power-on reset; the reasons accumulate until the firmware clears them by writing 1. `SREQ`, `LOCKUP` and `OFF` are not set: a soft reset reads 0 |
| Other POWER registers | Plain storage: read back what was written, no effect |
| `APPROTECT.FORCEPROTECT`, `APPROTECT.DISABLE` | Plain storage, on the same page. The start-up code writes them on the chip revision of the platform (§5.5). The debug access is never locked |

VBUS is controlled with `sysbus.power ControlWrite 0 <1|0>`, which `board_input "vbus"` calls.
The next reset of the machine is a pin reset after `sysbus.power ControlWrite 1 0`, and a power-on
reset after `sysbus.power ControlWrite 2 0`; both stop the watchdog. Any other reset of the machine
is a soft reset. The test keywords send them before `machine Reset`: `Press The Reset Button` the
pin reset, `Power Down The Badge` the power-on reset, after which it also clears the RAM
(`sysbus.ram ZeroAll`): Renode keeps the RAM across a reset of the machine, where the chip loses
its content when the power goes.

### 5.3 NVMC (`nrf52840_nvmc.py`)

Renode maps the flash as plain memory and has no NVMC model, so page erases are ignored.

| Function | Behaviour |
|----------|-----------|
| `READY`, `READYNEXT` | Always 1: writes and erases complete immediately |
| `CONFIG` | Stored. Erases are ignored, with a warning, unless it is `EEN` |
| `ERASEPAGE`, `ERASEPCR1`, `ERASEPCR0`, `ERASEPAGEPARTIAL` | Erase the 4 KB page that holds the address. A partial erase completes on its first request |
| `ERASEALL` | Erases the flash and the UICR |
| `ERASEUICR` | Erases the UICR |
| `ICACHECNF`, `ERASEPAGEPARTIALCFG`, ACL registers | Plain storage. The ACL configuration can be read back by the tests, it is not enforced |

The erases act on each flash memory of the platform (§5.4) directly: in the data partitions
they set the bits back to 1, which a write cannot do.

### 5.4 Flash data partitions (`nrf52840_flash_nor.py`)

Renode maps the flash as plain memory, where a write stores its value. On the chip a write only
clears bits: the result is the old content AND the written value, and only an erase sets bits.
b0 relies on it: it revokes a key by writing `0xFFFF0000` over the valid token `0x50FAFFFF`
(result `0x50FA0000`), and writes its monotonic counters as halfwords inside words whose other
half is `0xFFFF`.

The CPU executes only from plain memory, so the flash model serves the data partitions, where no
code runs. The flash is split at the partitions of the board devicetree:

| Range | Memory | Partition | Platform |
|-------|--------|-----------|----------|
| `0x00000`–`0xF7FFF` | `flash` | Application built without bootloaders | `tessera.repl` |
| `0x00000`–`0x06FFF` | `flash` | b0 | `tessera_boot_chain.repl` |
| `0x07000`–`0x07FFF` | `flash_provision`, flash model | b0 provision data | `tessera_boot_chain.repl` |
| `0x08000`–`0xF7FFF` | `flash_images` | MCUboot S0 and S1, application slots | `tessera_boot_chain.repl` |
| `0xF8000`–`0xFFFFF` | `flash_settings`, flash model | Settings storage, then the key revocation and the security counter of MCUboot (pages `0xFE000` and `0xFF000`) | Both |

An application built without bootloaders starts at `0x0` and runs over the b0 partitions, so only
the boot chain platform splits the provision data page.

| Function | Behaviour |
|----------|-----------|
| Read, 1, 2 or 4 bytes | The stored content |
| Write, 1, 2 or 4 bytes | Stores the old content AND the written value |
| Storage | The memory `<name>_storage`, at a reserved address of the nRF52840 (`0x3E000000` provision data, `0x3E001000` settings) that no firmware uses. The NVMC model erases it and `flash_state.py` keeps it in `flash.bin` without the bit-clearing rule |

Not modelled: writes are accepted whatever the NVMC `CONFIG` is, and a word can be written any
number of times between erases (two on the chip).

The settings service keeps NVS on the settings storage: its writes clear bits as on the chip, and
its garbage collector erases pages through the NVMC model. An erase ends at once on Renode, while
the nRF52840 takes up to 85 ms per page with the CPU stalled: the time of a write that collects
garbage, and of the erase of an unreadable storage, is checked on the prototype only.

### 5.5 FICR

The Renode platform sets only the device address. `tessera_platform.resc` adds, with the values
of the nRF52840 QIAA:

| Register | Value | Read by |
|----------|-------|---------|
| `CODEPAGESIZE` | `0x1000` | The flash protection of b0 and MCUboot (`fprotect`): without it b0 refuses to start |
| `CODESIZE` | `0x100` | Flash size checks |
| `INFO.PART`, `INFO.RAM`, `INFO.FLASH` | `0x52840`, `0x100`, `0x400` | Part information |
| `0x10000130`, chip family | `0x8` | The start-up code (MDK) and MPSL: without it MPSL resets the chip again and again |
| `0x10000134`, chip revision | `0x5` | The same code, which chooses the workarounds of the errata with it |

The last two are not in the product specification. Their values come from `nrf52_erratas.h` of the
MDK: `0x8` is the nRF52840, and from revision `0x5` on it has the access port protection that
software controls (configuration 249), which Nordic documents for revision 3, build code Fx0. With
them the start-up code applies the workarounds of errata 36 (CLOCK registers), 66 (TEMP
calibration) and 136 (`RESETREAS`), and loads `APPROTECT.DISABLE` from the UICR, as on a chip of
that revision. The calibration values of errata 66 read 0.

### 5.6 USBD (Renode `NRF_USBD`)

Renode 1.17 contains a `USB.NRF_USBD` model that its nRF52840 platform does not use.
`tessera.repl` adds it at `0x40027000`, with the USBD interrupt (39). No host is attached, so
nothing enumerates the device: the USB functions are tested on `native_sim` (§6).

When VBUS arrives, the Zephyr driver (`udc_nrf`) writes `READY` to `EVENTCAUSE`, enables the
USBD and then waits for `READY` with the interrupts locked. On the chip the USBD sets `READY`
within microseconds. The model keeps `EVENTCAUSE` as written, so the wait ends at once. Without a
model at `0x40027000` the register reads 0 and the whole firmware hangs as soon as VBUS is
present.

| Function | Behaviour |
|----------|-----------|
| `ENABLE`, `USBPULLUP`, `EVENTCAUSE` | Read back what was written: the driver can enable the USBD and connect its pull-up |
| Bus events (reset, suspend, resume, setup packets) | Never raised: no host |

### 5.7 TWIM (`nrf52840_twim/`, C#)

The Zephyr I2C driver of both buses uses the TWIM, the I2C master with EasyDMA. Renode 1.17 models
only the legacy TWI (`I2C.NRF52840_I2C`), whose data go through the `TXD` and `RXD` registers:
with the TWIM driver every transfer that carried data waited for events that never came, and the
driver gave up after its 500 ms timeout. `tessera.repl` moves `twi0` and `twi1` to free addresses
and registers the TWIM model in their place: `twim0` (`0x40003000`, IRQ 3, ST25DV bus) and `twim1`
(`0x40004000`, IRQ 4, STSAFE-A120 bus).

| Function | Behaviour |
|----------|-----------|
| Transfers | The tasks, events and shortcuts that nrfx uses, data read from and written to RAM by EasyDMA, `TXD.AMOUNT` and `RXD.AMOUNT` |
| Acknowledgment | An address without a device, or one that a device model refuses, is not acknowledged (`ERRORSRC.ANACK`); a data byte that a device model refuses gives `ERRORSRC.DNACK`. The device models answer through the interface `II2CPeripheralWithAcknowledge` of the TWIM model |
| Timing | Each byte takes 9 bit times at the bit rate of `FREQUENCY`, in virtual time; the device models see the address and the data at the end of their bytes |

The complete list, the sources and the deviations are in the fidelity sheet,
`renode/models/nrf52840_twim/README.md`.

### 5.8 ST25DV (`st25dv/`, C#)

The NFC tag of the board, ST25DV64KC, at both device selects on `twim0`: 0x53 (user memory and
dynamic registers) and 0x57 (system configuration area). It behaves as the `native_sim` emulator
of the driver, and the device vectors of `tests/vectors/st25dv/` check both
(`tests/system/nfc/st25dv_vectors.robot` on Renode).

| Function | Behaviour |
|----------|-----------|
| I2C | Identification, factory registers, user memory and areas, I2C password and security session, static and dynamic registers, write cycles of 5 ms per row and boot after low power down (0.6 ms) during which no transfer is acknowledged |
| NFC_LOW_PWR | Low power down while the line is driven high; an undriven line reads low (pull-down of the tag) |
| RF side | Field of a reader, RF block writes, RF busy: monitor methods of `sysbus.twim0.st25dv`, used by the keywords `Bring An NFC Reader Near The Badge`, `Take The NFC Reader Away`, `Move An NFC Reader Past The Badge` (passes at exact badge times, the emulation paused between the steps), `Write The Tag Over NFC`, `Read The Tag Over NFC`, `Make The NFC Reader Hold The Tag`, `Make The NFC Reader Release The Tag`, `NFC Interrupt Should Have Pulsed` |
| NFC_INT | Pulses of the IT_TIME of GPO2 on the RF events enabled in GPO1 |
| Reset of the nRF52840 | The EEPROM of the tag (memory, registers, password) is kept; a new machine starts with a factory-new tag |

The differences from the emulator, the sources and the monitor interface are in its fidelity
sheet, `renode/models/st25dv/README.md`.

### 5.9 STSAFE-A120 (`stsafe_a120/`, C#)

The secure element of the board at 0x20 on `twim1`: a subset of the `native_sim` emulator of the
driver, what the application needs on Renode, where no USB host drives the functions that sign
or use symmetric keys, and where the board has no host keys. The device vectors of
`tests/vectors/stsafe_a120/` check it and the emulator
(`tests/system/crypto/stsafe_a120_vectors.robot` on Renode).

| Function | Behaviour |
|----------|-----------|
| Supply and RESET | SEC_PW_CTRL and SEC_RST with the pulls of the board, discharge of 50 ms, tI2C_READY of 20 ms, the violations of the power sequence counted |
| Frames | CRC-16/X-25, no acknowledge while a command is processed (the waits of STSELib), the response read again from its start |
| Commands | Echo, Reset, Generate Random, Read and Update of the SPL05 partition with its access conditions, Query of the product data, data partition, private key table, command authorization and host key slot |
| Not modelled | Key pairs, signatures, symmetric key slots, host keys and session: status 0x04, or 0x0A for a protected command. Tested on `native_sim` |
| Reset of the nRF52840 | The pins are released: the supply goes off and RESET low. The data zones are kept |

The subset, the differences from the emulator and the monitor interface are in its fidelity
sheet, `renode/models/stsafe_a120/README.md`. `RefuseNextTransfers` makes the model stop
acknowledging, as after a bus fault: the keywords `Make The Secure Element Stop Answering` and
`Make The Secure Element Answer Again` use it to fail the self-test of an update on trial
(`tests/system/boot/mcuboot.robot`).

### 5.10 UARTE (`nrf52840_uarte/`, C#)

Renode's UART model in EasyDMA mode writes a byte that arrives while the receive buffer is full
past the buffer, and the next `STARTRX` loses it. The interrupt-driven Zephyr driver receives byte
by byte, clearing `EVENTS_ENDRX` before it triggers `STARTRX`: a byte from the host that arrives
between the two was lost, now and then, and an smpmgr request to the serial recovery test build
of MCUboot got no answer. The model of `models/nrf52840_uarte/` derives from Renode's and keeps
such a byte in the receive FIFO until the next `STARTRX`, as on the chip. A platform description
cannot change the type of a peripheral that the Renode platform declares: `tessera.repl` moves
`uart0` and `uart1` to free addresses and registers the model in their place.

| Peripheral | Address, IRQ | Use |
|------------|--------------|-----|
| `uarte0` | `0x40002000`, 2 | Debug UART: console of the firmware, terminal tester of the tests |
| `uarte1` | `0x40028000`, 40 | Serial recovery of the MCUboot test build, bridged to a host pseudo-terminal |

The rest of the behaviour, the deviations and the monitor counter `BytesKeptBeforeStartRx` are
in the fidelity sheet, `renode/models/nrf52840_uarte/README.md`.

### 5.11 WDT (`nrf52840_wdt/`, C#)

Renode's `NRF52840_Watchdog` is reset with the machine, so a soft reset stops it, and it does not
tell the POWER model that it reset the machine. On the chip, the watchdog keeps counting across a
soft reset: the application reboots with one after a fault and takes over the running watchdog,
which MCUboot feeds meanwhile. The model of `models/nrf52840_wdt/` behaves as the chip: a soft
reset leaves it running with its configuration, and only its own reset, a pin reset or a power-on
reset stops it. `tessera.repl` leaves Renode's `wdt` off the bus and registers the model as
`watchdog` at its address (`0x40010000`, IRQ 16).

The registers, the timing, the deviations and the monitor members (`WatchdogResets`, `Reloads`,
`Running`) are in the fidelity sheet, `renode/models/nrf52840_wdt/README.md`.

## 6. Gaps and workarounds

| Feature | Renode 1.17 | Workaround | Effect on the tests |
|---------|-------------|------------|---------------------|
| UICR | SVD register stubs only, writes are lost | UICR memory (§5.1), kept in `uicr.bin` | None |
| POWER | Not modelled, the clock model owns the page | POWER model (§5.2) | VBUS, power-mode transitions and the boot mode can be tested |
| NVMC page erase | Not modelled | NVMC model (§5.3) | Settings and image swaps can be tested |
| Flash write rules | Writes are plain memory writes: accepted whatever `CONFIG` is, and they can set bits to 1 | Flash model of the data partitions (§5.4): b0 provision data, settings and the security counter of MCUboot | Key revocation and the monotonic counters of b0, the security counter of MCUboot and the settings storage behave as on the chip. In the code partitions, firmware that writes without erasing, and in every partition firmware that writes with writes disabled, passes on Renode: caught by the hardware tests only |
| ACL (flash protection) | Registers stored, protection not enforced | The tests read the ACL configuration back | The protection set by b0 (b0 and provision data) and by MCUboot (slots S0 and S1, and the pages of the key revocation and of the security counter), write-protected, is checked on Renode. Its enforcement is tested on hardware (`needs-hw`) |
| APPROTECT | UICR value stored, no debug-port effect | None | Checked by inspection of the release build and on hardware |
| System OFF | `SYSTEMOFF` stored, the CPU keeps running | None | Deep sleep entry is tested up to the `sys_poweroff()` call, with `SYSTEMOFF` and the sense configuration of the wake-up lines read back (`tests/system/power/power_source.robot`). Wake-up from System OFF is `needs-hw`; its boot, that of a reset, is timed after a pin reset |
| `RESETREAS` | Reads 0 (power-on reset) after every reset | POWER model (§5.2): `DOG` from the WDT model, `RESETPIN` from a pin reset | Watchdog and pin resets are read by the firmware as on the chip. A soft reset reads 0 instead of `SREQ`, which the fault service handles as it does `SREQ`: a planned reboot. A CPU lockup is not modelled |
| RAM at power-on | Kept across every reset of the machine | `Power Down The Badge` clears it (§5.2) | Content kept in RAM, such as the fault record, is lost at power-on, as on the chip, where it is undefined. On the chip a watchdog or pin reset may also corrupt the RAM; on Renode it is kept |
| Brown-out, sleep events | Not raised | None | Not tested virtually |
| CryptoCell CC310 | Not modelled (`0x5002A000` unmapped). An image that initialises it fails its start-up and resets in a loop | The application keeps the CryptoCell driver off (`CONFIG_HW_CC3XX=n` in `app/boards/tessera_nrf52840.conf`) and takes its system entropy from the RNG peripheral, which Renode models. b0 verifies MCUboot with the Oberon software backend (`boards/tessera/Kconfig.sysbuild`), so Renode runs the same b0 as the badge, and MCUboot verifies the application with the functions of b0. Build without CryptoCell acceleration for Renode if a test needs crypto (to be decided with the crypto service and the MCUboot image decryption) | Crypto latency measured on Renode, including the boot verification, is not representative of the hardware |
| Recovery mode of MCUboot | Runs at about the host time. MCUboot polls its interface (the USB stack needs multithreading, which turns its idle wait off), and the recovery supervision sleeps 1 ms between the polls that find no line (`lib/bootloader/recovery/recovery_supervision.c`). Without that sleep, every turn accessed peripheral registers and one millisecond of badge time took 0.2 s to 0.6 s | Renode has no USB host for serial recovery over CDC ACM. A test build of MCUboot serves serial recovery on `uart1` instead, bridged to a host pseudo-terminal | `tests/system/boot/recovery.robot` checks the entry and the ways out with the MCUboot of the product; `tests/system/boot/serial_recovery.robot` runs smpmgr against the test build. The USB transport of serial recovery is tested on hardware (`needs-hw`) |
| USBD | Not in the nRF52840 platform. Renode's `NRF_USBD` model has no host attached | `tessera.repl` adds `NRF_USBD` (§5.6). The USB functions are tested on `native_sim`, where the Zephyr USB host stack enumerates the device on the virtual host controller | On Renode the device goes on the bus when VBUS arrives and off when it goes (`tests/system/usb/usb_power.robot`), and is never enumerated. Enumeration by a real host is tested on hardware (`needs-hw`) |
| I2C | `NRF52840_I2C` models the legacy TWI, without EasyDMA. With the TWIM driver of Zephyr every transfer that carries data never ends and the driver gives up after its 500 ms timeout; an address-only transfer ends without error. No ST25DV or STSAFE-A120 model | TWIM model (§5.7), ST25DV model (§5.8) and STSAFE-A120 model (§5.9) | The application starts without a device fault: the NFC content service finds a factory-new tag and, without an ST25DV password in the provisioning data of the board, leaves it unconfigured; the driver identifies the secure element, and the Password service finds it unpaired (no host keys on the board). The key pairs, signatures, symmetric keys and host session of the secure element are tested on `native_sim` only |
| NFC_INT edges | The first lost edge of the GPIOTE row below is a falling edge in toggle polarity. NFC_INT idles low and the ST25DV driver arms a rising edge (LoToHi polarity): its first edge is reported. In the source of the model (master branch), a pending IN event is overwritten at every edge of the pin, so an edge that does not match the polarity clears an event that the firmware has not handled yet, which the chip does not do | None needed: the interrupt handler runs within the pulse of the tag, 188 µs (IT_TIME 3) | `nfc_events.robot` checks that each pulse reaches the firmware: three passes of a reader give three one-shots of LED-2 |
| GPIOTE event channel, toggle polarity | The model takes the previous level of the pin as low when the channel is configured. The first falling edge after that is not reported: for BOOT and USER, active low and high when released, the first press after every start of the firmware is lost. Later edges are reported | The test keywords prime the button before each press (`Prime Button`): a pulse of 1 ms ends with a rising edge, which the model reports, and the gpio-keys debounce then reads the button released, as before, so the pulse gives no input event | None with the keywords. A test that drives `boot_button` or `user_button` with `board_input` must prime it the same way. A press held at power-up is not affected: its first edge is the release, which is reported |
| GPIO sense, PORT event | The `SENSE` field of `PIN_CNF` is stored and read back, but no DETECT signal or PORT event is raised: a pin configured for edge detection through the sense mechanism (`sense-edge-mask` of the GPIO node) gives no event | None: the board uses a GPIOTE event channel for BOOT and USER. The charger outputs are sampled, not interrupt driven | The arming of the System OFF wake-up lines is checked through `PIN_CNF.SENSE`. If the board moves the buttons to the sense mechanism, for example to lower the idle current, they stop working on Renode until a model is added |
| Hardware watchdog | Renode's `NRF52840_Watchdog` stops at every reset of the machine, a soft reset included, and is not reported in `RESETREAS` | WDT model (§5.11) | A watchdog reset is tested on Renode. Its timing on the chip (the low-frequency clock) and the content of the RAM after it are tested on hardware (`needs-hw`) |
| FICR | Only `DEVICEADDR` and `DEVICEADDRTYPE` are set, other reads return 0 | Flash geometry, part information, chip family and revision set (§5.5) | Code that reads other FICR values (device ID, variant, TEMP calibration) sees zeros |
| Clock, RTC overflow | Some writes logged as unhandled (`TRACECONFIG`, RTC `OVRFLW`) | None | No effect seen on the application |
| Timing | Instruction-accurate, not cycle-accurate, at 100 MIPS. Virtual time advances with the emulation; the flash and the 32.768 kHz crystal take no time | Boot milestones (§3.3): the boot time of the hardware is estimated from the executed instructions and the waits | Timing tests use virtual time and generous margins; the boot time is an estimate ([boot_latency.md](boot_latency.md)); real timing is measured on hardware |
| UART reception (EasyDMA) | A byte that arrives with the receive buffer full and `EVENTS_ENDRX` already cleared is written past the buffer, `RXD.AMOUNT` exceeds `RXD.MAXCNT` and the next `STARTRX` loses it. The interrupt-driven Zephyr driver clears ENDRX, then triggers `STARTRX`, for every byte | UARTE model (§5.10) | None. Before the model, a byte from the host could fall between the two writes: MCUboot dropped the request without an answer and an smpmgr upload of `serial_recovery.robot` timed out, a few times in CI. The platform self-test replays the sequence of the driver |
| UART interrupt enables | The UARTE model defers a write to `INTENSET` to the next synchronisation point of the machine. A machine paused between the write and that point, then reset, enables the interrupt on the next firmware: b0 then loops in the UARTE interrupt, whose `TXSTOPPED` and `ENDTX` events it does not handle, and prints nothing | `Power Down The Badge` runs the machine for one quantum (100 µs) after the pause and before the reset, so the deferred actions act on the firmware that asked for them. A shorter run overflows in Renode 1.17 when the pause falls inside a quantum | None with the keyword. A test that resets a running machine another way must do the same. Found when the application printed more at start-up (I2C device models): the boot chain test that powers down right after the application starts |

The signed boot chain (b0, MCUboot, application) runs on Renode with the workarounds above: the
FICR flash geometry, the flash model of the b0 provision data (on the nRF52840 b0 keeps its keys
and counters in that flash page, not in OTP) and the software crypto backend of b0, which MCUboot
uses too.

## 7. Updating Renode

Renode is pinned in `.devcontainer/Dockerfile` (`RENODE_VERSION`, `RENODE_SHA256`). After an
update:

1. Check whether `platforms/cpus/nrf52840.repl` still registers `clock` on `0x40000000` and has
   no POWER, NVMC or UICR model. A native model replaces the Python one: remove the model and the
   relocation from `tessera.repl`.
2. Check that it still declares the flash as one memory named `flash` at `0x0`, which
   `tessera.repl` and `tessera_boot_chain.repl` resize (§5.4), and whether it sets more FICR
   values (§5.5).
3. Check whether the nRF52840 platform now adds a USBD model at `0x40027000`, which would replace
   the one of `tessera.repl` (§5.6). The platform self-test checks that `NRF_USBD` still ends the
   enable wait of the Zephyr driver.
4. Check whether the nRF52840 platform now models the TWIM (EasyDMA) at `0x40003000` and
   `0x40004000`: a native model with acknowledgment from its devices would replace
   `models/nrf52840_twim/` (§5.7). The platform self-test checks the address NACK of the model.
   The C# models are compiled against the new Renode at the first run: a changed framework API
   shows there.
5. Check whether `NRF52840_UART` now compares `RXD.AMOUNT` with `RXD.MAXCNT` before a DMA
   transfer: run the UARTE test of the platform self-test with `uarte0` and `uarte1` declared as
   `UART.NRF52840_UART` in `tessera.repl`. If it passes, Renode's model is enough: remove
   `models/nrf52840_uarte/` (§5.10). The model derives from `NRF52840_UART` and reads its
   registers: a changed register map shows in the same test.
6. Run the platform self-test, the boot chain suite and the USB power suite (§2).
7. Review the gaps of §6.
