# tessera-fw

Firmware for the Tessera badge (Nordic nRF52840 / Insight SiP ISP1807), built
on Zephyr RTOS through the **nRF Connect SDK v3.4.1**.

This repository is a west **manifest repository** (T2 topology) and a
**Zephyr module**: out-of-tree boards, drivers and devicetree bindings live
here, and the SDK is pulled in by `west.yml` at a pinned release.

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
cd firmware
west build -b tessera/nrf52840 -d build/tessera    app
west build -b native_sim       -d build/native_sim app
```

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

The modules, files and functions of the firmware are documented with Doxygen comments in the code
(rule P11 of the [coding standard](docs/coding_standard.md)). The `documentation` job of the CI
generates the HTML reference, fails on any undocumented symbol, and publishes the reference as the
`api-documentation` artefact. To generate it locally, in the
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
  images. Flash `build/tessera/merged_tessera_nrf52840.hex`. The images are
  signed with the development keys of `keys/dev/`. MCUboot verifies the
  application (ECDSA P-256) on every boot with the crypto functions of b0, and
  is hardened against fault injection (`app/sysbuild/mcuboot.conf`).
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
  | `0xF8000` | Settings storage | 32 KB |

- **Signing keys:** builds use the NCS/MCUboot **debug keys** and print a
  warning; they are not secure. Production signing keys are kept offline and
  are never committed.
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
| NFC_INT | P0.31 | 42 | ST25DV GPO | CMOS output (12-pin package, VDCG supplied): event = high level / positive pulse → active high | `st25dv` `gpo-gpios` |
| NFC_LOW_PWR | P0.15 | 37 | ST25DV LPD | Active high (low-power-down); no external pull | `st25dv` `lpd-gpios` |
| SYS_LED | P0.23 | 47 | LED-2 via Q3 N-MOSFET | Active high; 510 kΩ gate pull-down | `sys_led` (`led0`) |
| USB_LED | P0.19 | 45 | LED-3 via Q2 N-MOSFET (populate option) | Active high; 510 kΩ gate pull-down | `usb_led` (`led1`) |
| USR_PB | P0.25 | 41 | BOOT microswitch SW2 to GND | Active low; R37 510 kΩ pull-up | `boot_button` (`sw0`, `mcuboot-button0`) |
| RST_PB | P0.18 | 13 | RESET microswitch SW1, J3.10 | nRESET | `&uicr` `gpio-as-nreset` |
| CHG_STAT | P0.04 | 35 | BQ25170 STAT | Open drain, active low; R44 100 kΩ pull-up | `zephyr,user` `chg-stat-gpios` |
| CHG_PG | P0.13 | 29 | BQ25170 /PG | Open drain, active low; R45 100 kΩ pull-up | `zephyr,user` `chg-pg-gpios` |
| HW_VER_0 / 1 / 2 | P0.29 / P0.28 / P0.30 | 46 / 48 / 44 | Revision straps | 510 kΩ pull-down fitted, pull-up DNP → revision 0 = `0b000` | `zephyr,user` `hw-ver-gpios` |
| UART_TX / UART_RX | P0.22 / P0.20 | 17 / 15 | J3.7 / J3.8 | Debug UART, 115200 Bd; RX internal pull-up | `&uart0`, `zephyr,console` |
| VBUS_nRF | VBUS | 12 | USB VBUS via R30 | VBUS detection by the POWER/USBD peripheral (no GPIO) | — |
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
| `lib/` | Kconfig-gated libraries: `platform/` (platform services), `services/` (domain services), `transport/` (USB, BLE) |
| `include/tessera/` | Public headers, one per module |
| `tests/` | Test suites, mirroring `lib/` and `drivers/`. How to run and write them: [tests/README.md](tests/README.md) |
| `renode/` | Renode platform, peripheral models and scripts. See [docs/renode_platform.md](docs/renode_platform.md) |
| `scripts/` | Helper scripts: coverage, traceability, static checks; `gitlint/` holds the commit message rules |
| `app/sysbuild.conf`, `app/sysbuild/` | Sysbuild configuration of the application (signing keys) and configuration fragments of the bootloader images; board defaults are in `boards/tessera/Kconfig.sysbuild` |
| `keys/dev/` | **Development-only, insecure** keys: signing keys, and the STSAFE-A120 host keys of the development units. See [keys/dev/README.md](keys/dev/README.md). Production keys are never committed |
| `docs/` | Firmware documentation |

The repository is self-contained: building it needs only this repository
and the projects fetched by `west.yml`.

## License

Apache-2.0, see [LICENSE](LICENSE). Each file states its license with an SPDX identifier
(docs/coding_standard.md, P9).

The projects in `deps/` keep their own licenses. STSELib, built into the application, is under the
BSD-3-Clause license: a binary distribution reproduces its copyright notice, conditions and
disclaimer (`deps/modules/crypto/stselib/LICENSE.txt`) in its documentation.
