# ST25DV model (Renode)

`ST25DV.cs` models the I2C side of the ST25DV04KC, ST25DV16KC and ST25DV64KC dynamic NFC tags
(datasheet DS13519) on the Tessera Renode platform. It sits on the TWIM model
(`../nrf52840_twim/`), at both device selects of the tag: `twim0` 0x53 (user memory, dynamic
registers) and 0x57 (system configuration area). It reads its low-power-down input NFC_LOW_PWR
(P0.15) on `gpio0` and drives the interrupt input NFC_INT (P0.31) with its GPO.

The model behaves as the `native_sim` emulator of the driver,
`drivers/nfc/st25dv/emulator/`: its fidelity sheet (`README.md` there) is the reference for what
both model, the datasheet readings they share, and what neither models. This sheet lists only
what differs. The device vectors of `tests/vectors/st25dv/` run against both
(`tests/drivers/nfc/st25dv/vectors/` with Twister, `tests/system/nfc/st25dv_vectors.robot` on
Renode).

## Sources

- Datasheet DS13519 rev 8: registers, factory values, write cycle (tW 5 ms per row), boot time
  after LPD (0.6 ms), I2C password and security session, GPO and its pulse duration (GPO2).
- The emulator of the driver, for the behaviour the datasheet leaves open (its "inferred
  behaviour" section).

## Differences from the emulator

| Point | Emulator | Model |
|-------|----------|-------|
| Refused write | The whole transfer is not acknowledged | The first byte the tag cannot take is not acknowledged (DNACK), as on the device; the bytes before it are acknowledged. Nothing is written in either |
| Write without a complete address (1 byte) | Not acknowledged, so that a driver error shows | Acknowledged, as on the device; nothing happens |
| Execution of a write or password command | When the transfer arrives | At the stop condition, when the device starts its write cycle |
| GPO pulse | Instantaneous | Lasts the IT_TIME of GPO2: 301 µs − IT_TIME × 37.65 µs (188 µs at the factory value) |
| Reset | `st25dv_emulator_reset()` restores a factory-new device | A reset of the nRF52840 keeps the EEPROM (user memory, static registers, password), the GPO and the supply of the tag; the pins of the nRF52840 are released, so LPD goes to its pull-down level. The factory state is the one of a new machine |
| Timing | Kernel clock of `native_sim` | Virtual time of the machine, at the instants of the bus phases of the TWIM model |
| Line changes | GPIO emulator callbacks | The level of P0.15 is read from `gpio0` when the line changes (in a scheduled action, at the exact time) and before each address byte: a change of the pin direction alone, without a level change, is seen at the next access |

A password command with an unknown validation code, a write password command without the
security session, and a password command longer than 17 bytes are not acknowledged at the
validation code (or at the extra byte); a shorter one is acknowledged and ignored. The emulator
refuses all of them; the datasheet does not say which byte the device refuses.

## Monitor and test interface

Methods and properties of `sysbus.twim0.st25dv`, used by the Robot keywords of the NFC reader
(`tests/system/backends/renode/renode.resource`):

| Member | Effect |
|--------|--------|
| `SetRfField true\|false` | The field of an NFC reader appears or disappears |
| `WriteOverRf <offset> "<hex>"` | An RF reader writes one to four 4-byte blocks; returns `False` if the tag refuses |
| `ReadMemory <offset> <length>` | The user memory as a reader without password protection reads it, in hexadecimal |
| `SetRfBusy true\|false` | RF request in progress: no I2C transfer acknowledged |
| `SetPassword "<hex>"`, `SetStaticRegister <address> <value>` | State of a provisioned or configured unit, without access checks |
| `RefuseNextTransfers <count>` | The next transactions are not acknowledged |
| `GpoPulses`, `RefusedTransfers`, `ProgrammedRows`, `SessionOpen`, `LowPowerDown`, `RfField` | Statistics and state |

Parameters of the platform description (`renode/tessera.repl`): `variant` (`ST25DV64KC`, the part
of the bill of materials, `ST25DV16KC` or `ST25DV04KC`), `gpio` and `lowPowerDownPin`.

## Validation

- The device vectors pass on the model, through the TWIM model and the Zephyr drivers; a model
  without the write cycle of a user memory write fails them.
- The platform self-test reads the identification through the TWIM registers, and checks the LPD
  and GPO wiring (`renode/tests/tessera_platform.robot`).
- Not compared with the device yet: the points of the emulator sheet and the differences above
  are checked on a prototype, where the same vectors run against the tag.
