# ST25DV emulator

Emulator of the I2C side of the ST25DV04KC, ST25DV16KC and ST25DV64KC (datasheet DS13519), for
the `native_sim` tests. It replaces the device of each `st,st25dv` devicetree node on the Zephyr
I2C emulation controller, so the real driver runs against it. Tests control it through
`<tessera/drivers/st25dv_emulator.h>`.

This page is the fidelity sheet of the emulator: what it models, how, and how it differs from the
real device.

## Modelled

| Feature | Behaviour |
|---------|-----------|
| Variants | 04KC, 16KC and 64KC, selected by `st25dv_emulator_reset()`. Default: 64KC, the part of the bill of materials |
| Device selects | User memory (E2 = 0, the node address) and system configuration area (E2 = 1). Other addresses are not acknowledged, like RFSwitchOn/RFSwitchOff with `I2C_CFG` at its factory value |
| Factory state | Static registers at their datasheet factory values, user memory and I2C password filled with 0x00, I2C security session closed. UID: JF product code, ST manufacturer code, fixed serial number |
| Transfers | Device select alone, write (address, optional data), current address read, random address read. Internal address counter shared by both device selects |
| User memory reads | Sequential, across area borders, until an unreadable byte, then 0xff. A byte of an area read protected by I2CSS is unreadable while the session is closed (area 1 never). On the 64KC the dynamic registers follow the memory |
| User memory writes | Up to 256 bytes in one transfer, inside the memory and inside one area, or nothing is written. Refused: bytes write protected by I2CSS while the session is closed, bytes locked by LOCK_CCFILE (session or not). One write cycle per EEPROM row (16 bytes) touched |
| Areas | ENDA1–ENDA3 define up to four areas. A new end is refused unless it follows the programming rules (ENDA1 needs ENDA2 and ENDA3 at the end of memory, ENDA2 needs ENDA3 there, each end after the previous one) |
| I2C security session | Present password command: the session opens with the right password and closes with a wrong one. If the two copies of the password differ, nothing happens. Closed at power-down and boot |
| I2C password | Write password command: refused while the session is closed, one write cycle. The password reads at 0x0900 while the session is open |
| Static registers | 0x0000–0x0023 readable. Writes: one byte per transfer, session open, GPO1 to LOCK_CFG only, one write cycle |
| Dynamic registers | Readable, loaded from their static images at boot. I2C_SSO_Dyn follows the session |
| Write cycle | No transfer acknowledged during the write time of the rows written. Default: the datasheet maximum, 5 ms per row |
| Low power down | Follows the `lpd-gpios` line through the GPIO emulator. While the line is high, no transfer is acknowledged. After it goes low, nothing is acknowledged during the maximum boot time (0.6 ms). A line that is not an output reads low (internal pull-down) |
| RF interface | Only its effect on I2C: while busy, no transfer is acknowledged |

## Not modelled

- Dynamic register writes, and the interrupt status (IT_STS_Dyn reads 0x00).
- Fast transfer mode mailbox: reads return 0xff and writes are refused, as with fast transfer
  mode disabled.
- Effects of the static registers on the device behaviour, apart from the areas and their I2C
  protection: GPO, RF management, energy harvesting, I2C_CFG (the emulator stays at its
  devicetree address).
- RF passwords and RF protection of the areas (RFAnSS).
- GPO output.
- RF commands, energy harvesting, I2C timeouts and bus speed limits.

## Timing

Delays use the kernel clock (`k_uptime_ticks()`), so they advance with the simulated time of
`native_sim`. A test suite that checks sub-millisecond behaviour sets
`CONFIG_SYS_CLOCK_TICKS_PER_SEC=32768`, the tick rate of the nRF52840.

## Fault injection

| Function | Effect |
|----------|--------|
| `st25dv_emulator_set_rf_busy()` | RF request in progress: no transfer acknowledged |
| `st25dv_emulator_refuse_next_transfers()` | The next transfers are not acknowledged, device selects alone included |
| `st25dv_emulator_set_write_time()` | Write time of one row, for example longer than the datasheet maximum |
| `st25dv_emulator_set_static_register()` | Any static register value, for example an unknown IC reference |
| `st25dv_emulator_set_password()` | Any I2C password, for example the unique password of a provisioned unit |

## Deviations from the real device

- **Unsupported transfers are refused.** A write with an incomplete address, or a transfer of more
  than two messages, is not acknowledged, so that a driver error shows up in the tests. The real
  device would acknowledge some of these framings.
- **Refused write: whole transfer.** The real device acknowledges the bytes before the first
  inhibited one. The emulator refuses the whole transfer. Both write nothing.
- **Address counter after an unreadable address** keeps incrementing. The real device stops it
  (I2C dead state). No driver depends on it.
- **Exact timing.** The write time and the boot time are fixed values, the datasheet maxima by
  default. The real device is usually faster.
