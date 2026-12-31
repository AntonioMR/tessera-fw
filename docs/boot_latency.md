# Boot latency

The time of a cold boot, from a reset until the application is ready, and the share of the
verifications of the bootloaders in it. Requirement NFR-05 (`docs/requirements.md`) refers to this
document.

## 1. Requirement and figure

NFR-05 asks for a documented bound on the time that the bootloader verification adds to a cold
boot. The bound proposed for the product specification covers the whole boot, verification
included:

> A cold boot, from a reset or a wake-up from System OFF until the application is ready (Run
> state), SHALL take no more than **1000 ms**, bootloader image verification included.

- **Start:** the release of the reset: power-on, the RESET switch, or a wake-up from System OFF,
  which the nRF52840 handles as a reset. The boot is the same in each case: b0, MCUboot, then the
  application.
- **End:** the Run state of the application, which LED-2 shows with the first lit step of its
  start pattern (`docs/led_indication_scheme.md`). The release image has no log, so the end is the
  same on Renode and on the prototype.
- **Case:** a normal boot of a confirmed image, the release build, with the largest application
  that the primary slot holds (§5), on USB power and on battery. The figure covers the worse of
  the two.
- **Outside the figure:** the first boot of an update (MCUboot swaps the slots and the
  application runs its self-tests before it confirms it), the entry into recovery mode, and a boot
  with BOOT held, which adds the 30 ms debounce of MCUboot (reported in §4).

The figure is the estimate of §3 for that case, 864 ms, with a reserve of 15 % for what the
estimate leaves out, rounded up to a multiple of 50 ms: the reads of a unit that is paired with its
secure element, about 53 ms (§4), and the start of BLE, which the application does not do yet. It
holds until
the prototype measures the boot (§7). `tests/system/boot/boot_latency.robot` fails when the
estimate exceeds it.

## 2. Boot milestones

| Segment | From | To | What runs |
|---------|------|----|-----------|
| b0 start-up | Reset (`z_arm_reset` of b0) | `bl_validate_firmware_local` | Start-up of b0 |
| b0 verifies MCUboot | `bl_validate_firmware_local` | `z_arm_reset` of MCUboot | SHA-256 of the MCUboot of slot S0 and its ECDSA P-256 signature, the monotonic counter, the jump |
| MCUboot start-up | `z_arm_reset` of MCUboot | `boot_go` | Kernel and drivers of MCUboot, the hooks; on the hardware the start-up of the 32.768 kHz crystal too |
| MCUboot verifies the application | `boot_go` | `mcuboot_status_change(BOOTABLE_IMAGE_FOUND)` | SHA-256 of the application and its ECDSA P-256 signature, the security counter, the key revocation; and the swap of an update |
| MCUboot starts the application | `BOOTABLE_IMAGE_FOUND` | `z_arm_reset` of the application | Clean-up of the peripherals, the jump |
| Application start-up | `z_arm_reset` of the application | `main` | Kernel, drivers and `SYS_INIT` of the application |
| Application Init | `main` | First lit step of LED-2 | The Init state: settings, modules, services, the search for an unfinished erase of the user data in the secure element, then Run |

In recovery mode, the last milestone is the first lit step of LED-2 by MCUboot, after MCUboot has
checked the images: the segments after the start-up of MCUboot make one.

## 3. Estimate on Renode

Renode executes the instructions at a fixed speed (`PerformanceInMips`, 100 by default on the
nRF52840) and gives no time to the flash, the buses or the clocks. While the processor sleeps, the
virtual time runs to its next event. The test bench records each milestone with its virtual time
and the instructions executed since the reset (`renode/boot_timing.py`, CPU hooks at the functions
of §2, read from the ELF files of the build, and the edges of LED-2), and estimates each segment
for the hardware (`tests/system/resources/boot_timing.py`):

```
hardware time = instructions × 1.5 cycles / 64 MHz + waits
waits         = virtual time − instructions / 100 MIPS
boot          = Σ segments + 250 ms (LFXO start-up)
figure        = boot × 1.15, rounded up to a multiple of 50 ms
```

- **1.5 cycles per instruction:** the Cortex-M4 executes most instructions in one cycle; the flash
  wait states and the misses of the instruction cache of the nRF52840 make the average higher. The
  boot is dominated by SHA-256 over the flash, about 37 instructions per byte in MCUboot. The value
  is an assumption until the prototype measures it.
- **Waits:** the virtual time in which the processor executed nothing: sleeps, timeouts, the BOOT
  debounce, and the devices that Renode models with their timing (the secure element, the I2C
  buses). Renode starts executing about 0.3 ms after power-up, counted as a wait.
- **LFXO:** MCUboot and the application wait for the 32.768 kHz crystal
  (`CONFIG_SYSTEM_CLOCK_WAIT_FOR_STABILITY`), 0.25 s typical (nRF52840 product specification),
  which Renode does not model. MCUboot starts it; its clean-up stops the high-frequency clock only,
  so the application finds the crystal running and does not wait again. It counts once.
- **Not modelled:** the timing of the flash (an erase or a write takes no time, so a swap is short),
  the cycles of each instruction, the crystal, System OFF (the CPU keeps running after `SYSTEMOFF`,
  so a wake-up is timed as a pin reset).

## 4. Results

Measured on 2026-12-31, firmware version 0.1.0, release build: application 244 927 bytes signed,
MCUboot 60 392 bytes (slot S0: 80 KB). The test images come from `scripts/make_boot_test_images.py`;
the largest application, `application_full_size.hex`, fills 401 258 bytes signed (§5).

Largest release application on USB power, the case of the figure:

| Segment | Virtual (ms) | Instructions | Waits (ms) | Hardware estimate (ms) |
|---------|-------------:|-------------:|-----------:|-----------------------:|
| b0 start-up | 0.337 | 3 735 | 0.300 | 0.4 |
| b0 verifies MCUboot | 40.910 | 4 090 979 | 0 | 95.9 |
| MCUboot start-up | 0.745 | 73 681 | 0.009 | 1.7 |
| MCUboot verifies the application | 169.430 | 16 942 995 | 0 | 397.1 |
| MCUboot starts the application | 0.006 | 650 | 0 | 0.02 |
| Application start-up | 2.622 | 262 171 | 0 | 6.1 |
| Application Init | 103.511 | 672 662 | 96.785 | 112.6 |
| LFXO start-up (hardware only) | | | | 250.0 |
| **Total** | 317.562 | 22 046 873 | 97.093 | **863.8** |

The two verifications take 57 % of the boot: SHA-256 and ECDSA P-256 in b0 for MCUboot, and in
MCUboot for the application. The hash of the application grows with its size, about 0.88 ms of
hardware time per KB: the size of the application is the main term that the firmware controls.
An MCUboot that fills slot S0 would add about 17 ms to the verification of b0.

Init waits about 97 ms for the secure element: before Run, a confirmed image looks there for the
marker of an erase of the user data that did not end. Most of it is the power-up: 50 ms so that the
supply falls before it is switched on again, 1 ms for its rise and 20 ms until the device answers.

The badge on Renode is not paired with its secure element. A paired one also reads the areas of the
services, which are queued before the marker, over the secure channel: on `native_sim`, with the
processing times of the STSAFE-A120 emulator and ticks of 1 ms, it enters Run 157 ms after the
start of the kernel, and the unpaired one on Renode after 104 ms. The boot of a paired badge is
then about **917 ms**, within the 1000 ms, with about 80 ms left for BLE. The read of the marker
takes 24 ms of it.

Every boot of `boot_latency.robot`:

| Boot | Image | Hardware estimate (ms) | Within NFR-05 |
|------|-------|-----------------------:|---------------|
| Largest application, USB power | Release | 863.8 | Checked (limit) |
| Largest application, battery | Release | 863.8 | Checked (limit) |
| Application of the build, battery | Release | 729.2 | Reported |
| Largest application, USB power | Debug | 888.6 | Reported |
| BOOT held on battery | Release, largest | 893.9 | Reported (+30 ms debounce) |
| Pin reset, USB power | Release, largest | 863.4 | Reported |
| First boot of an update, battery | Release | 1211.4 | Reported, outside the figure |
| Entry into recovery mode, BOOT and USB power | Release, largest | 775.1 | Reported, outside the figure |

- USB power and battery boot alike, within 0.1 ms.
- The first boot of an update takes about 20 M instructions more in MCUboot (the update verified,
  then the swap, without the erase time of the flash), and its Init waits 100 ms for the self-tests
  of an image on trial: it looks for the marker once the image is confirmed. On the hardware the erases of the swap add several seconds.
- MCUboot checks the images before it enters recovery mode, so the entry costs the verification of
  the application too.

## 5. Largest application image

The largest application is the primary slot without the space that the build reserves at its end
for the swap and the trailer, `CONFIG_ROM_END_OFFSET` (0x2096 bytes): 401 258 bytes, the 392 KB
of FW-20. `application_full_size.hex` pads the application of the build with erased bytes so that
the signed image, its TLVs included (hash, key hash, signature, security counter), fills it.

MCUboot refuses an image whose signed size, TLVs included, exceeds the largest image of a swap
(`app_max_size()`: the slot without two sectors, 401 408 bytes). The build derives
`CONFIG_ROM_END_OFFSET` from those two sectors and an estimate of 150 bytes of TLVs for ECDSA
P-256, made without a security counter. The TLVs of the application take 162 to 163 bytes: an
application whose code ends within about 13 bytes of the 392 KB would build, then be refused at
boot. The 90 % limit of FW-20 keeps the release image far from it.

## 6. Running

```bash
firmware/scripts/run_renode_tests.sh tests/system/boot/boot_latency.robot
```

The script builds the debug and release boot chains and their test images. Each test writes its
records and its report to `build/renode-tests/boot-latency/<test>.txt` and `.md`, and logs the
report in the Robot log (`log.html`, an artefact of the Renode job in CI). The record file
holds the speed of the CPU, then one event per line: `<time_us> <instructions> <name> <value>`.
`Watch The Boot Milestones` starts the recording before power-up (or before a reset), and
`Measure The Boot Time` runs the badge, writes the report and returns the estimate
(`tests/system/resources/badge.resource`).

## 7. Measurement on the prototype

The estimate stands until the prototype measures the boot with a logic analyzer:

| Channel | Signal | Use |
|---------|--------|-----|
| 1 | nRESET (RESET switch), or VDD for a power-on | Start of the boot |
| 2 | LED-2 | End of the boot: first rising edge after the start |
| 3 | UART TX (debug image only) | The milestones of the log: b0, MCUboot, the application states |

1. Release image of the largest size (`application_full_size.hex`), confirmed: on USB power, then
   on battery, 10 boots each, from power-on and from the RESET switch. The worst boot is compared
   with the figure.
2. The debug image, for the log milestones: the share of b0, of MCUboot and of the application,
   and the start-up of the crystal.
3. The cycles per instruction: the verification of MCUboot (from the start of MCUboot to its jump,
   on the log) against its instruction count of §4.
4. A wake-up from System OFF by USB power, and the first boot of an update (with the erases of the
   swap).

If the measured boot exceeds the figure, or the cycles per instruction differ from 1.5, the
constants of `boot_timing.py` and the figure are revised. The start of BLE in Init will use part of
the reserve.
