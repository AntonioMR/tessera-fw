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
west build -b nrf52840dk/nrf52840 -d build/nrf52840dk app
west build -b native_sim          -d build/native_sim  app
```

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
| `sysbuild/` | Sysbuild configuration (NSIB, MCUboot) |
| `docs/` | Firmware documentation |

The repository is self-contained: building it needs only this repository
and the projects fetched by `west.yml`.
