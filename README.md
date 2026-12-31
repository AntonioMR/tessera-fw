# tessera-fw

Firmware for the Tessera badge, an open-hardware cryptographic identity badge in credit-card
format: a Nordic nRF52840 (Insight SiP ISP1807 module), an STMicroelectronics ST25DV NFC tag and
an STMicroelectronics STSAFE-A120 secure element, with USB-C, three buttons and LEDs. The firmware
is built on Zephyr RTOS through the **nRF Connect SDK v3.4.1**. The hardware design is in
[tessera-hw](https://github.com/AntonioMR/tessera-hw).

> **Status: work in progress.** No badge prototype exists yet: the firmware runs on emulated
> hardware only (`native_sim`, Renode, USB/IP). It has not been audited, the keys of `keys/dev/`
> are public, and it must not be used to protect real credentials. See [SECURITY.md](SECURITY.md).

This repository is a west **manifest repository** (T2 topology) and a
**Zephyr module**: out-of-tree boards, drivers and devicetree bindings live
here, and the SDK is pulled in by `west.yml` at a pinned release.

## Features

- **Security key:** FIDO2 / CTAP2 authenticator over USB HID, with the hmac-secret extension.
- **OpenPGP card:** smart card over USB CCID (PC/SC), for GnuPG: signature, decryption and
  authentication keys, PINs and the touch confirmation of the user interaction flag.
- **Password keyboard:** stored passwords typed as a USB HID keyboard on a button gesture.
- **NFC business card:** a vCard in the NDEF message of the ST25DV tag, read by phones. The
  approach of a reader shows on LED-2 and counts as an activity of the user; the badge retries its
  own accesses to the tag while a reader holds it.
- **Status LED:** LED-2 shows the system state by priority: the error code of a faulty module,
  the upload window, the button feedback and confirmations, the start, the crypto activity (also
  during an erase of the user data), the
  charge, NFC and BLE; it stays off when idle
  ([docs/led_indication_scheme.md](docs/led_indication_scheme.md)).
- **USB session LED:** LED-3 is lit while the host uses the OpenPGP card, and after it until the
  secure element and the settings storage have finished: off means safe to unplug. Each command of
  the host makes a short dip.
- **Management:** SMP (MCUmgr) over USB CDC ACM, with a plugin for `smpmgr`
  ([scripts/smpmgr/](scripts/smpmgr)); firmware images are accepted only while an upload window,
  opened on the badge, is open. The fault report, the stack uses and the version information are
  read in every state, Error included (`smpmgr ... tessera fault report`, `tessera version`).
  The runtime parameters are listed in every state and set in Run (`tessera parameter list`,
  `set`, `reset`).
- **Security event log:** the latest 64 security events (wrong and changed PINs, factory resets,
  changes of the vCard, the passwords and the parameters, the updates and their outcome, the
  windows of the management interface) are kept in the settings storage, without personal data.
  The host reads them (`tessera log read`) while the access window, confirmed on a button of the
  badge, is open (`tessera access open`).
- **User data erase:** one command (`tessera erase request`), sent while the access window is open
  and confirmed with another press on the badge, erases every data and key of the user and returns
  the badge to its factory default state. An erase that a power loss interrupts is completed at the
  next start-up.
- **Crypto service:** one PSA-shaped interface for every key, held in the STSAFE-A120 (over its
  secure channel) or in the nRF52840.
- **Secure boot:** b0 (NSIB) → MCUboot → application, ECDSA P-256 signatures, MCUboot hardened
  against fault injection. A cold boot of the largest application, verifications included, takes
  an estimated 864 ms, about 917 ms once the badge is paired with its secure element, within
  1000 ms ([docs/boot_latency.md](docs/boot_latency.md)).
- **Tests:** unit and integration suites on `native_sim`, the complete image on Renode, and the
  USB functions end to end through USB/IP with the host stacks
  ([tests/README.md](tests/README.md)).

Bluetooth LE is not implemented yet.

## Getting started

To set up the environment from scratch (host tools, NCS toolchain, west
workspace, first build), follow
**[docs/dev_environment_setup.md](docs/dev_environment_setup.md)**. Alternatively, use the
**[development container](docs/development_container.md)** (VS Code dev container or plain
Docker), the same image CI runs in.

Quick start, for a machine that already has the v3.4.1 toolchain installed:

```bash
nrfutil sdk-manager toolchain launch --ncs-version v3.4.1 --shell
west init -m https://github.com/AntonioMR/tessera-fw tessera-ws
cd tessera-ws
west update
west patch apply
west zephyr-export
cd firmware
west build -b tessera/nrf52840 -d build/tessera    app
west build -b native_sim       -d build/native_sim app
```

## Documentation

| Document | Contents |
|----------|----------|
| [docs/dev_environment_setup.md](docs/dev_environment_setup.md) | Host tools, NCS toolchain, west workspace, build, flash |
| [docs/development_container.md](docs/development_container.md) | The development and CI container image |
| [docs/coding_standard.md](docs/coding_standard.md) | Code and commit rules, how they are checked, documented deviations |
| [docs/continuous_integration.md](docs/continuous_integration.md) | CI jobs, artefacts and the local command of each job |
| [tests/README.md](tests/README.md) | Test levels, how to run and write the suites |
| [docs/renode_platform.md](docs/renode_platform.md) | The emulated nRF52840 platform and its limits |
| [docs/requirements.md](docs/requirements.md) | Product and firmware requirements, traced to the tests |
| [docs/led_indication_scheme.md](docs/led_indication_scheme.md) | LED-2 patterns and their priorities, LED-3 and the safe eject |
| [docs/boot_latency.md](docs/boot_latency.md) | The cold boot time (NFR-05): milestones, estimate on Renode, results, measurement on the prototype |
| [docs/key_management.md](docs/key_management.md) | Signing keys, the key check of the build, production keys and builds, revocation |
| [docs/versioning.md](docs/versioning.md) | The version of the firmware and of MCUboot, the identity of a build, the names of the images, releases |
| [API reference](https://antoniomr.github.io/tessera-fw/) | Modules, files and functions, generated with Doxygen from `master` |

## Coding standard

Code follows the Zephyr Coding Guidelines and the project rules of
**[docs/coding_standard.md](docs/coding_standard.md)**, which also lists the documented deviations.
Install the commit hooks with `pre-commit install` (see
[step 6 of the setup](docs/dev_environment_setup.md#6-install-the-commit-hooks)).

## Continuous integration

Every push to `master` and every pull request runs `.github/workflows/ci.yml`: the checks of the
coding standard, the builds with their footprint report and every virtual test level, in the
development container. Its jobs, artefacts and the local command of each job:
**[docs/continuous_integration.md](docs/continuous_integration.md)**.

## API documentation

The reference of `master` is published at **<https://antoniomr.github.io/tessera-fw/>**.

The modules, files and functions of the firmware are documented with Doxygen comments in the code
(rule P11 of the [coding standard](docs/coding_standard.md)). The `documentation` job of the CI
generates the HTML reference, fails on any undocumented symbol, and publishes the reference as the
`api-documentation` artefact; after a green run on `master`, the `pages` job deploys it on GitHub
Pages. To generate it locally, in the
[development container](docs/development_container.md):

```bash
scripts/run_static_checks.sh documentation   # build/static-checks/documentation/html/index.html
```

## Board targets

| Target | Use | Boot chain |
|--------|-----|------------|
| `tessera/nrf52840` | Tessera badge (ISP1807-LR) — product target | b0 (NSIB) → MCUboot → app |
| `native_sim` | Host executable for unit and integration tests | — |

Renode is not a separate board target: it runs the unmodified
`tessera/nrf52840` build on an emulated nRF52840 for virtual system tests.
The platform, how to run it and its limits: [docs/renode_platform.md](docs/renode_platform.md).

### `tessera/nrf52840`

The board definition lives in `boards/tessera/` and mirrors the tessera-hw
schematic. The pin assignment is documented below (source: tessera-hw
schematic netlist, module U4 = ISP1807-LR). Any schematic change to these
nets must update the table and the board devicetree
(`tessera_nrf52840.dts`, `tessera_nrf52840-pinctrl.dtsi`) together.

- **Boot chain:** the board enables NSIB (b0) and MCUboot by default
  (`boards/tessera/Kconfig.sysbuild`), so a plain `west build` produces all
  images. Flash `build/tessera/merged_tessera_nrf52840.hex`. b0 verifies
  MCUboot, and MCUboot verifies the application (ECDSA P-256) on every boot
  with the crypto functions of b0; MCUboot is hardened against fault injection
  (`app/sysbuild/mcuboot.conf`).
- **Recovery mode:** MCUboot serves serial recovery (SMP) on a USB CDC ACM
  interface (`app/sysbuild/mcuboot_recovery.dtsi`), with the bootloader
  pattern on LED-2, which it also shows while it swaps the slots for an update
  or a revert (`lib/bootloader/indication`). It enters
  it only with USB power: when BOOT is held at reset, or when the application
  has set the boot mode (GPREGRET) before rebooting for the bootloader. The
  recovery hook of MCUboot (`lib/bootloader/recovery`) checks both at
  start-up, with USB power read from the VBUS detection driver
  (`drivers/vbus_detect`, one backend per microcontroller family); MCUboot
  then checks the images and enters recovery mode. Without a valid application
  it waits there for an image, and without USB power it turns the device off
  until USB power wakes it up. Serial recovery serves image list, image upload
  and reset only, as a USB device with its own product ID. A reset leaves it,
  and the hook resets the device after 5 minutes without a command (when the
  application is valid) or when USB power goes away; a reset from the RESET pin
  alone does not enter it.
- **Anti-rollback:** b0 boots an MCUboot only if its firmware version
  (`SB_CONFIG_TESSERA_MCUBOOT_VERSION`) is not lower than the monotonic counter
  of the provision data (240 slots, one per MCUboot update). MCUboot refuses an
  application whose security counter, signed in the image and derived from its
  version (`app/VERSION`, [docs/versioning.md](docs/versioning.md)), is lower
  than the counter it keeps in a flash page of its own
  (`lib/bootloader/security_counter`): an older update, and on every boot an
  older image written by serial recovery. The counter rises when an update is
  confirmed or installed permanently, or when an image boots without a swap; a
  boot of the same version writes nothing. MCUboot write-protects the page
  before it starts the application (`drivers/flash_write_protect`).
- **Image confirmation and revert:** an update installed by a swap boots in
  test mode. The application confirms it (`boot_write_img_confirmed()`) once
  its checks pass: the self-test of Init, the start of every module and the
  self-test of the services that have one (the crypto service sends the
  secure element an Echo). Otherwise the device reboots and MCUboot goes back
  to the previous image. MCUboot records the revert in a byte of retained
  memory (`lib/bootloader/update_report`, GPREGRET2), which the application
  logs and publishes at its next start-up. A hang or a crash during the boot
  of an update resets the device (fault handling, below), and MCUboot reverts
  it; a revert that MCUboot resumes after a reset during the swap is not
  reported.
- **Fault handling:** every fatal error (CPU exception, stack overflow,
  assert, kernel panic) is recorded with the module of its thread in the
  retained RAM region, and the device reboots, in debug and release builds
  alike (`lib/platform/fault`). The supervisor, in the main thread, checks the
  job time limit of the running work item of every module and sends a ping to
  an idle module: a fault is recorded and the device reboots. It feeds the
  hardware watchdog (15 s) after each check, so that a stopped supervisor
  resets the device. At the next start-up the fault counts against its module:
  a module with 3 faults in consecutive unstable boots is quarantined and not
  started, and 3 faults that no module caused keep the application in Error;
  the faults of the application itself, which cannot be left out, count so.
  60 s in Run make the boot stable and clear the counters, as do a pin reset
  and another image. The 3 faults (K) and the 60 s (T) are the defaults of
  runtime parameters (settings storage, below); the record keeps K with the
  counters it applies to. An access through a null pointer faults at once (MPU).
  The fault report holds no memory content; debug builds also print a core
  dump of the faulting thread on the log, which release builds never have.
- **Settings storage:** the settings service (`lib/platform/settings`) keeps
  the runtime parameters (faults before quarantine, stable-boot time,
  inactivity and quiesce timeouts) in the settings storage of Zephyr, on NVS
  in the 6 pages of the storage partition, with a CRC on each value. A change
  is written only when it differs from the stored value, after a delay that
  groups a burst of changes, and only once the application runs: an update in
  test mode never changes the storage. An unreadable storage fails the
  self-test of an update; a confirmed image erases it and goes on with the
  defaults. A new parameter is only appended and a stored value keeps its
  name, type and unit, so an older firmware reads the values it knows after a
  rollback. The management interface lists and sets them (group 106). Each change of a
  parameter is recorded in the security event log.
- **Security event log:** the security log (`lib/platform/security_log`)
  keeps the latest 64 events in the settings storage, one key per event. An
  event holds its sequence number, the number of the start-up, the uptime, a
  time (0 until the badge has a clock), its type, detail and count, and two
  values: never a PIN, a key, a password, a vCard or a bond address. A
  repetition in the same start-up is merged into its event, and a bucket
  bounds the writes (32, one more each minute): a flood of events cannot wear
  the flash, and what waits beyond the room of the log is counted and
  recorded. The state of the log (start-up count, bucket, merged counts,
  waiting events) lives in the retained RAM region, checked at start-up and
  rebuilt from the storage when it is not valid; after a power loss the
  start-up count goes on from the latest event. The log writes only once the
  image is confirmed: the events of an update on trial wait for its
  confirmation and are dropped if it is reverted. The application records the
  outcome of each update at start-up (installed, reverted, or refused by the
  bootloader), and each service its own events. The management interface
  reads the log (group 107) in Run, while the access window that the user
  confirms on a button is open; no command clears it, and the user cannot
  turn it off. Only the erase of the user data empties it, and leaves its
  own event.
- **User data erase:** the application erases the user data in a lifecycle
  state of its own, Erase, step by step: it publishes each step, the services
  erase their data and report, and the next step starts once they all have, or
  after 20 s (`<tessera/user_data_erase.h>`):

  1. The crypto service writes a marker in the secure element, then zeroes the
     zones of the public keys and certificates.
  2. NFC, password keyboard, security key and token erase their data and keys.
  3. The settings service erases every page of its storage, the security log
     records the erase, and the fault record is emptied.
  4. The crypto service removes the marker.

  The badge then restarts, after 2 s in which the host can read the result. A
  start-up that finds the marker runs the erase again from its first step,
  before Run; an update in test mode does so once it is confirmed. A part that
  cannot be erased (an NFC tag that a reader holds, for example) does not stop
  the others: the marker is removed, the badge goes back to Run, and the host
  reads the failed parts, which the event of the log keeps too. Without the
  marker nothing is erased: a unit that is not paired with its secure element
  refuses the erase this way, after the confirmation.

  | Erased | Kept |
  |--------|------|
  | vCard of the NFC tag | Configuration and password of the NFC tag |
  | Passwords, credentials and PIN of the security key, keys, PINs and data of the OpenPGP card | Device key and ST certificate of the secure element |
  | Trusted public keys and certificates | Host keys and provisioning data (UICR) |
  | Settings storage: parameters, security event log, and the BLE bonds once there are any | Firmware, security counter and key revocation pages |
  | Fault record | Numbering of the security event log |

  The secure element cannot empty a slot of a private key: each key of the
  user is replaced by another one, generated on the spot and never used, whose
  public half stays in the annulled record of its slot. The numbering of the
  log starts again only if the power is lost between the erase of the storage
  and the event of the erase. The management interface asks for the erase and
  reads its progress (group 100, commands 4 and 5).
- **Build types:** debug by default; release with `-- -DFILE_SUFFIX=release`,
  which every image receives: the application adds `app/release.conf`, b0
  adds `app/sysbuild/b0_release.conf`, and MCUboot reads
  `app/sysbuild/mcuboot_release.conf` instead of `app/sysbuild/mcuboot.conf`
  (no console output or logging).
- **Flash layout:** defined in devicetree
  (`boards/tessera/tessera_nrf52840-partitions.dtsi`); NCS Partition Manager
  is not used. The layout is **frozen**: b0 hard-codes the MCUboot slots and
  MCUboot hard-codes the application slots, so changing any boundary after
  devices ship breaks field updates.

  | Offset | Partition | Size |
  |--------|-----------|------|
  | `0x00000` | b0 | 28 KB |
  | `0x07000` | b0 provision data | 4 KB |
  | `0x08000` | MCUboot (S0) | 80 KB |
  | `0x1C000` | MCUboot (S1) | 80 KB |
  | `0x30000` | Application, primary slot | 400 KB |
  | `0x94000` | Application, secondary slot | 400 KB |
  | `0xF8000` | Settings storage | 24 KB |
  | `0xFE000` | First valid verification key of MCUboot (written by MCUboot only) | 4 KB |
  | `0xFF000` | Security counter of the application (written by MCUboot only) | 4 KB |
- **RAM layout:** frozen too, since b0 cannot be updated. The last 1 KB of the
  RAM (`0x2003FC00`) is a retained region outside the RAM of every image (b0,
  MCUboot, application: 255 KB from `0x20000000`), so that its content
  survives a soft reset through the bootloaders. The fault record and the
  state of the security event log live there. The application keeps the region powered in System
  OFF; the bootloaders do not, so a System OFF of MCUboot loses it, like a power
  loss.

- **Signing keys:** every build is signed with **development keys**, which are
  public and not secure (`keys/dev/`). b0 verifies MCUboot with a signing key
  and two reserve keys, and MCUboot verifies the application with a signing
  key and two reserve keys of its own, from
  `SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES` (`sysbuild/`). In both, an
  image verified with a reserve key revokes every key before it, permanently: a
  reserve key replaces a compromised signing key. MCUboot revokes at the first
  boot of the application without an update operation, so once an update is
  confirmed, and keeps the first valid key in a flash page of its own
  (`lib/bootloader/key_revocation`), write-protected like the security counter.
  Production signing keys are kept offline and are never committed; the build
  refuses a debug image signed with keys other than the development keys
  ([docs/key_management.md](docs/key_management.md)).
- **Console:** UART on the J3 debug header (pin 7 = TX, pin 8 = RX,
  115200 8N1). RTT over SWD is also available.
- **Flashing / debugging:** SEGGER J-Link on J3 (default runner):
  `west flash -d build/tessera`.

#### GPIO and peripheral map

| Net | nRF52840 pin | ISP1807 pad | Connected to | Polarity / electrical notes | DTS |
|-----|--------------|-------------|--------------|----------------------------|-----|
| SCL1 / SDA1 | P0.06 / P0.03 | 34 / 38 | ST25DV (U6) SCL/SDA | 10 kΩ pull-ups to VCC (R1/R2) | `&i2c0`, 400 kHz |
| SCL2 / SDA2 | P0.05 / P0.02 | 36 / 40 | STSAFE-A120 (U7) via R12/R8 (0 Ω) | 10 kΩ pull-ups to switched VCC_SEC (R3/R4). Shared-bus option R9/R5 is DNP | `&i2c1`, 400 kHz |
| SEC_PW_CTRL | P0.17 | 27 | Q1 P-MOSFET gate (STSAFE load switch) | Active low; R27 100 kΩ pull-up → SE off at reset | `stsafe_power` (`power-domain-gpio`) |
| SEC_RST | P0.08 | 32 | STSAFE-A120 RESET | Active low; R42 100 kΩ pull-down → SE held in reset while the pin is not driven | `stsafe` `reset-gpios` |
| NFC_INT | P0.31 | 42 | ST25DV GPO | CMOS output (12-pin package, VDCG supplied): event = high level / positive pulse → active high | `st25dv` `gpo-gpios`; `system_off_wake_up` |
| NFC_LOW_PWR | P0.15 | 37 | ST25DV LPD | Active high (low-power-down); no external pull | `st25dv` `lpd-gpios` |
| SYS_LED | P0.23 | 47 | LED-2 via Q3 N-MOSFET | Active high; 510 kΩ gate pull-down | `sys_led` (`led0`) |
| USB_LED | P0.19 | 45 | LED-3 via Q2 N-MOSFET (populate option) | Active high; 510 kΩ gate pull-down | `usb_led` (`led1`) |
| BOOT_PB | P0.25 | 41 | BOOT microswitch SW2 to GND, TP18 | Active low; R37 510 kΩ pull-up | `boot_button` (`sw0`, `mcuboot-button0`); `system_off_wake_up` |
| USR_PB | P0.27 | 39 | USER microswitch SW3 to GND, TP20 | Active low; R46 510 kΩ pull-up. Not read by MCUboot | `user_button`; `system_off_wake_up` |
| RST_PB | P0.18 | 13 | RESET microswitch SW1, J3.10 | nRESET | `&uicr` `gpio-as-nreset` |
| CHG_STAT | P0.04 | 35 | BQ25170 STAT | Open drain, active low; R44 100 kΩ pull-up | `charger` `stat-gpios` |
| CHG_PG | P0.13 | 29 | BQ25170 /PG | Open drain, active low; R45 100 kΩ pull-up | `charger` `pg-gpios` |
| HW_VER_0 / 1 / 2 | P0.29 / P0.28 / P0.30 | 46 / 48 / 44 | Revision straps | 510 kΩ pull-down fitted, pull-up DNP → revision 0 = `0b000` | `zephyr,user` `hw-ver-gpios` |
| UART_TX / UART_RX | P0.22 / P0.20 | 17 / 15 | J3.7 / J3.8 | Debug UART, 115200 Bd; RX internal pull-up | `&uart0`, `zephyr,console` |
| VBUS_nRF | VBUS | 12 | USB VBUS via R30 | VBUS detection by the POWER/USBD peripheral (no GPIO) | `vbus_detect` (MCUboot) |
| D+ / D- | USB | 8 / 10 | USB-C via USBLC6 ESD | — | `zephyr_udc0: &usbd` |
| SWDIO / SWDCLK | SWD | 28 / 30 | J3.2 / J3.4 | J-Link (default runner) | — |
| SWO | P1.00 | 57 | J3.6 | Trace output; logging uses UART or RTT | — |
| NFC1 / NFC2 | P0.09 / P0.10 | 2 / 4 | Unconnected | NFCT unused (NFC handled by ST25DV) | `&uicr` `nfct-pins-as-gpios` |

All other GPIOs are unconnected.

#### I2C devices

| Device | Bus | 7-bit address | Notes |
|--------|-----|---------------|-------|
| ST25DV (user memory / dynamic registers, E2 = 0) | `i2c0` | `0x53` | System configuration area at `0x57` (E2 = 1) |
| STSAFE-A120 | `i2c1` | `0x20` | Default address of the device, which STSELib also uses |

#### Clocks and power

- **32.768 kHz:** the ISP1807 integrates the LF crystal (±40 ppm including drift and aging) →
  `CONFIG_CLOCK_CONTROL_NRF_K32SRC_XTAL`, accuracy class 50 ppm.
- **32 MHz:** integrated HF crystal (±40 ppm), no board configuration required.
- **DC/DC:** the ISP1807 integrates the REG1 DC/DC inductor → `&reg1` in DC/DC mode.
- **REG0 / UICR.REGOUT0:** not applicable. The module exposes no VDDH pad, so the nRF52840 runs in
  normal-voltage mode with VCC_nRF supplied by the TPS62840 buck. `&reg0` stays disabled.
- **STSAFE-A120 supply:** VCC_SEC is gated by Q1 and off at reset. It is the power domain
  `stsafe_power` of the `stsafe` node, switched by device runtime power management. Per DS14609
  §7.2, RESET must be low before or together with VCC, stay low while VCC is removed, and I2C is
  ready at most 20 ms (tI2C_READY) after reset release. The driver drives RESET around the
  supply, and the `i2c1` pins have no internal pull-up (checked at build time), so the SoC never
  powers the secure element while VCC_SEC is off. The supply rise time (`startup-delay-us`, 1 ms)
  and the time VCC_SEC takes to fall to 0.3 V (`off-on-delay-us`, 50 ms) are estimates, to be
  measured on the prototype.

## Repository layout

| Path | Contents |
|------|----------|
| `west.yml` | West manifest: the pinned NCS release, and STSELib (the STSAFE-A middleware of STMicroelectronics, built by the STSAFE-A120 driver), both in `deps/` |
| `zephyr/module.yml` | Zephyr module definition (board root, dts root, drivers) |
| `app/` | Application: state machine and wiring between modules |
| `boards/` | Out-of-tree board definitions (Tessera badge) |
| `drivers/` | Out-of-tree device drivers, one directory per class (`crypto/stsafe_a120/`, `nfc/st25dv/`, `provisioning_data/`, …), each with its `native_sim` emulator or emulated backend |
| `dts/bindings/` | Devicetree bindings for out-of-tree drivers |
| `lib/` | Kconfig-gated libraries: `bootloader/` (hooks built into MCUboot), `platform/` (platform services), `services/` (domain services), `transport/` (USB; BLE is a placeholder) |
| `include/tessera/` | Public headers, one per module |
| `tests/` | Test suites, mirroring `lib/` and `drivers/`. How to run and write them: [tests/README.md](tests/README.md) |
| `renode/` | Renode platform, peripheral models and scripts. See [docs/renode_platform.md](docs/renode_platform.md) |
| `scripts/` | Helper scripts: static checks and the commit message rules (`gitlint/`), coverage, traceability, footprint report, the version of a build and the names of its images (`firmware_version.py`), the production build (`build_production.py`), the Renode and USB/IP test runners and the boot test images of Renode (`make_boot_test_images.py`), and host clients of the USB functions (`fido2_client.py`, `pcsc_client.py`, the `smpmgr/` plugin) |
| `app/sysbuild.conf`, `app/sysbuild/` | Sysbuild configuration of the application (signing keys) and configuration fragments of the bootloader images; board defaults are in `boards/tessera/Kconfig.sysbuild` |
| `sysbuild/` | Sysbuild extension of the module: the list of verification keys of MCUboot, and the check of the signing keys of every build |
| `keys/dev/` | **Development-only, insecure** keys: signing keys, and the STSAFE-A120 host keys of the development units. See [keys/dev/README.md](keys/dev/README.md). Production keys are never committed |
| `docs/` | Firmware documentation |

The repository is self-contained: building it needs only this repository
and the projects fetched by `west.yml`.

## Security

Do not report vulnerabilities in public issues: see [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. The project has a single maintainer, so answers can take a
while. Before opening a pull request, install the commit hooks (`pre-commit install`), follow the
[coding standard](docs/coding_standard.md), commit messages included, and check that the CI
passes. Contributions are accepted under the license of the repository.

## License

Apache-2.0, see [LICENSE](LICENSE). Each file states its license with an SPDX identifier
(docs/coding_standard.md, P9).

The projects in `deps/`, fetched by `west.yml`, keep their own licenses. A binary distribution of
the images carries the licenses of the code they contain; the image artefact of the CI does it in
its `licenses/` folder:

- **Apache-2.0**: this firmware, Zephyr, MCUboot and zcbor. The license text, and the `NOTICE`
  file of MCUboot (`deps/bootloader/mcuboot/NOTICE`).
- **BSD-3-Clause**: STSELib (STMicroelectronics), built into the application. Its copyright
  notice, conditions and disclaimer (`deps/modules/crypto/stselib/LICENSE.txt`).
- **LicenseRef-Nordic-5-Clause**: Nordic Semiconductor code of the nRF Connect SDK and nrfxlib
  (`deps/nrf/LICENSE`), including b0 and binary libraries linked into the images: `nrf_oberon`
  (b0, MCUboot and the application) and `nrf_cc310_platform` (b0 and MCUboot). The images may be
  used only with a Nordic Semiconductor integrated circuit. A binary distribution other than the
  badge itself or an update for it reproduces the license in its documentation.
