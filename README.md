# tessera-fw

Firmware for the Tessera badge (Nordic nRF52840 / Insight SiP ISP1807), built
on Zephyr RTOS through the **nRF Connect SDK v3.4.1**.

This repository is a west **manifest repository** (T2 topology) and a
**Zephyr module**: out-of-tree boards, drivers and devicetree bindings live
here, and the SDK is pulled in by `west.yml` at a pinned release.

## Getting started

To set up the environment from scratch (host tools, NCS toolchain, west
workspace, first build), follow
**[docs/dev_environment_setup.md](docs/dev_environment_setup.md)**.

Quick start, for a machine that already has the v3.4.1 toolchain installed:

```bash
nrfutil sdk-manager toolchain launch --ncs-version v3.4.1 --shell
west init -m https://github.com/AntonioMR/tessera-fw tessera-ws
cd tessera-ws
west update
cd firmware
west build -b tessera/nrf52840    -d build/tessera     app
west build -b nrf52840dk/nrf52840 -d build/nrf52840dk app
west build -b native_sim          -d build/native_sim  app
```

## Board targets

| Target | Use | Boot chain |
|--------|-----|------------|
| `tessera/nrf52840` | Tessera badge (ISP1807-LR) — product target | b0 (NSIB) → MCUboot → app |
| `nrf52840dk/nrf52840` | nRF52840 DK — development before prototypes are available | app only |
| `native_sim` | Host executable for unit and integration tests | — |

### `tessera/nrf52840`

The board definition lives in `boards/tessera/` and mirrors the tessera-hw
schematic. The pin map is documented in the tessera repository,
`docs/004_firmware-architecture.md` §6 (DOC-04); keep both in sync.

- **Boot chain:** the board enables NSIB (b0) and MCUboot by default
  (`boards/tessera/Kconfig.sysbuild`), so a plain `west build` produces all
  images. Flash `build/tessera/merged.hex`.
- **Flash layout:** defined in devicetree
  (`boards/tessera/tessera_nrf52840-partitions.dtsi`); NCS Partition Manager
  is not used. The layout is **provisional** until it is frozen (tessera #46):

  | Offset | Partition | Size |
  |--------|-----------|------|
  | `0x00000` | b0 | 28 KB |
  | `0x07000` | b0 provision data | 4 KB |
  | `0x08000` | MCUboot (S0) | 64 KB |
  | `0x18000` | MCUboot (S1) | 64 KB |
  | `0x28000` | Application, primary slot | 416 KB |
  | `0x90000` | Application, secondary slot | 416 KB |
  | `0xF8000` | Settings storage | 32 KB |

- **Signing keys:** builds use the NCS/MCUboot **debug keys** and print a
  warning; they are not secure. Key management is defined in tessera #49.
- **Console:** UART on the J3 debug header (pin 7 = TX, pin 8 = RX,
  115200 8N1). RTT over SWD is also available.
- **Flashing / debugging:** SEGGER J-Link on J3 (default runner):
  `west flash -d build/tessera`.

## Repository layout

| Path | Contents |
|------|----------|
| `west.yml` | West manifest, imports the pinned NCS release into `deps/` |
| `zephyr/module.yml` | Zephyr module definition (board root, dts root, drivers) |
| `app/` | Main application |
| `boards/` | Out-of-tree board definitions (Tessera badge) |
| `drivers/` | Out-of-tree drivers |
| `dts/bindings/` | Devicetree bindings for out-of-tree drivers |
| `lib/` | Internal libraries shared by app and tests |
| `include/` | Public headers |
| `tests/` | Ztest / twister test suites |
| `renode/` | Renode platform and test scripts |
| `scripts/` | Helper scripts |
| `keys/dev/` | **Development-only** signing keys (production keys are never committed) |
| `sysbuild/` | Sysbuild image configuration (NSIB, MCUboot); board defaults are in `boards/tessera/Kconfig.sysbuild` |
| `docs/` | Firmware documentation |

The repository is self-contained: building it needs only this repository
and the projects fetched by `west.yml`.
