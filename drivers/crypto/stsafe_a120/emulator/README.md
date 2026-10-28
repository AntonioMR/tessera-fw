# STSAFE-A120 emulator

Emulator of the STSAFE-A120 secure element (datasheet DS14609) on its switched supply, for the
`native_sim` tests. It replaces the device of each `st,stsafe-a120` devicetree node on the Zephyr
I2C emulation controller, so the real driver runs against it. Tests control it through
`<tessera/drivers/stsafe_a120_emulator.h>`.

This page is the fidelity sheet of the emulator: what it models, how, and how it differs from the
real device.

## Modelled

| Feature | Behaviour |
|---------|-----------|
| Supply | Follows the supply switch control, the `enable-gpios` line of the power domain of the node (a `power-domain-gpio`), through the GPIO emulator. A control that is not an output reads as off, like the gate pull-up of the badge (R27) |
| RESET | Follows the `reset-gpios` line. A line that is not an output reads low, like the pull-down of the badge (R42) |
| Discharge | After the supply is switched off, VCC falls to 0.3 V in the `off-on-delay-us` time of the power domain: the board value |
| Power sequence | Checked on each change of the two lines (DS14609 section 7.2). Violations are counted in the statistics: supply switched on while RESET is high, supply switched on before the discharge, supply switched off while RESET is high, RESET driven high while the supply is off |
| Readiness | The device acknowledges its address while the supply is on, RESET is high and tI2C_READY has passed since it left reset. tI2C_READY is the datasheet maximum, 20 ms |
| Transfers | Any write or read while the device is ready. A write keeps its bytes (up to 512) as the last frame, a read returns the last frame, then zeros |

## Not modelled

- The command set: frame format, CRC, command processing time and the answers of the device.
  Reads return the last frame written (loopback), so the tests can check the data path.
- Standby mode and its wake-up (tWAKE-STDBY), and the warm reset (a RESET pulse with the supply
  on): no driver uses them yet.
- The I2C pins: the emulated bus has no pin levels, so powering the device through SDA or SCL is
  not checked. The driver checks at build time that the bus pins have no internal pull-up.
- Supply current, VCC slope and the security detectors of the device.

## Timing

Delays use the kernel clock (`k_uptime_ticks()`), so they advance with the simulated time of
`native_sim`. The suites set `CONFIG_SYS_CLOCK_TICKS_PER_SEC=32768`, the tick rate of the
nRF52840, so that the sub-millisecond supply rise time is modelled.

## Statistics

| Counter | Meaning |
|---------|---------|
| `accepted_transfers` | Transfers acknowledged |
| `refused_transfers` | Transfers not acknowledged: device not powered, in reset or before tI2C_READY |
| `supply_on_with_reset_released` | RESET was high when the supply was switched on |
| `supply_on_before_discharge` | The supply was switched on before VCC fell to 0.3 V |
| `supply_off_with_reset_released` | RESET was high when the supply was switched off |
| `reset_released_without_supply` | RESET was driven high while the supply was off |

`stsafe_a120_emulator_violations()` returns the sum of the four violation counters, and
`stsafe_a120_emulator_reset()` clears them.

## Deviations from the real device

- **Exact timing.** tI2C_READY is the datasheet maximum (20 ms); the real device is usually ready
  after 4.5 ms. The discharge time is the board value of the power domain, not a model of the
  supply capacitance.
- **Violations do not break the emulated device.** The real device may be damaged, latch up or
  stay in reset after a violation. The emulator counts it and goes on.

## Validation against the real device

Not validated yet: the emulator was written before the first prototype. The rise time, the
discharge time and tI2C_READY are measured on the bench, and the devicetree, the emulator and this
sheet are corrected where they differ.
