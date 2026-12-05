# TWIM model of the nRF52840 (Renode)

`NRF52840_TWIM.cs` models the TWIM of the nRF52840: the I2C master with EasyDMA that the Zephyr
driver (`i2c_nrfx_twim`, through nrfx) uses on both buses of the board. Renode 1.17 models only the
legacy TWI (`I2C.NRF52840_I2C`, data through the `TXD`/`RXD` registers, no EasyDMA): with it every
TWIM transfer that carries data waits for events that never come, and the driver gives up after
its 500 ms timeout.

`tessera.repl` moves Renode's `twi0` and `twi1` aside and registers `twim0` (`0x40003000`, IRQ 3)
and `twim1` (`0x40004000`, IRQ 4) in their place. The I2C device models register on them by
address.

## Sources

- nRF52840 Product Specification, TWIM chapter; register offsets and bits from the MDK headers of
  nrfx (`mdk/nrf52840.h`, `nrf52840_bitfields.h`).
- The sequences of `nrfx_twim.c` (nrfx of NCS v3.4.1): the tasks, shortcuts and events it uses,
  and its checks of `TXD.AMOUNT` and `RXD.AMOUNT`.

## Modelled

| Function | Behaviour |
|----------|-----------|
| `TASKS_STARTTX` | Start (or repeated start), address with the write bit, then `TXD.MAXCNT` bytes read from RAM at `TXD.PTR`. `TXD.MAXCNT` 0 sends the address only. Raises `EVENTS_TXSTARTED` at once |
| `TASKS_STARTRX` | Start (or repeated start), address with the read bit, then `RXD.MAXCNT` bytes written to RAM at `RXD.PTR`. Raises `EVENTS_RXSTARTED` at once |
| `TASKS_STOP` | Stop condition, at once or at the end of the running byte phase. Raises `EVENTS_STOPPED`. Every device of the transaction sees its end (`FinishTransmission`) |
| `TASKS_SUSPEND`, `TASKS_RESUME` | Suspend takes effect at the end of the running phase and raises `EVENTS_SUSPENDED`; the bus stays held for a repeated start |
| `EVENTS_LASTTX`, `EVENTS_LASTRX` | Raised when the last byte has been transferred |
| Shortcuts | `LASTTX_STARTRX`, `LASTTX_SUSPEND`, `LASTTX_STOP`, `LASTRX_STARTTX`, `LASTRX_SUSPEND`, `LASTRX_STOP` |
| `TXD.AMOUNT`, `RXD.AMOUNT` | Bytes transferred. After a data NACK, `TXD.AMOUNT` counts the byte that was not acknowledged |
| `ERRORSRC` | `ANACK` when no device acknowledges the address, `DNACK` when a device does not acknowledge a data byte; both raise `EVENTS_ERROR` and the bus stays held until `TASKS_STOP`, as on the chip. Cleared by writing 1 |
| `INTEN`, `INTENSET`, `INTENCLR` | Interrupt on any enabled event |
| `ENABLE` | Transfers start only with the TWIM enabled (6). Disabling it during a transfer abandons the transfer |
| `FREQUENCY` | Sets the bus timing (below). `PSEL`, `RXD.LIST`, `TXD.LIST` are stored only |

### Acknowledgment

A device model that implements `II2CPeripheralWithAcknowledge` (declared in this file) answers the
acknowledge bits: `AcknowledgesAddress` for the address byte of each start and repeated start,
`WriteAcknowledged` for the data bytes of a write. `AcknowledgesAddress` receives the address, so
that a model registered at several addresses (the ST25DV) knows which one the transfers that
follow use. A Renode device with only `II2CPeripheral`
acknowledges everything. An address without a device is not acknowledged (`ANACK`).

### Timing

The transfers take the time of the bus, in virtual time: 9 bit times per byte (8 data bits and the
acknowledge bit), the address byte included, at the bit rate of `FREQUENCY`: 100, 250 and
400 kbps for the documented values, 390 kbps for the value that nrfx writes for 400 kbps (erratum
219). A read of 13 bytes after a 2-byte write at 400 kbps lasts about 0.4 ms, as on the badge.

- The address is acknowledged or not at the end of the address byte, the data at the end of the
  data bytes: the device models take their decisions at those instants.
- Read data reach RAM, and written data reach the device, at the end of the data bytes.
- Start, repeated start and stop conditions take no time.

## Not modelled

- Clock stretching, bus arbitration, the pin levels of SCL and SDA, the `PSEL` connection.
- `ERRORSRC.OVERRUN` (the model never receives more bytes than `RXD.MAXCNT`).
- The EasyDMA array list (`LIST`): the pointers do not move after a transfer.
- The byte boundary between `EVENTS_LASTTX`/`EVENTS_LASTRX` and the end of the last byte: the
  events are raised at the end of it.
- PPI connections of the TWIM events and tasks.

## Deviations from the chip

- A `SUSPEND` task during a transfer takes effect at the end of the transfer, not after the byte
  in progress.
- A start task while a byte phase is running is ignored with a warning; the behaviour of the chip
  is not specified.

## Validation

Checked by the platform self-test (`renode/tests/tessera_platform.robot`: address without a
device) and by the device vector suites run on Renode, which drive both buses through the Zephyr
driver. Not compared with the chip yet: the timing of the bus and the `AMOUNT` after a data NACK
come from the product specification.
