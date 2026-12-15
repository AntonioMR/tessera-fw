# UARTE model of the nRF52840 (Renode)

`NRF52840_UARTE.cs` is Renode's UART model of the nRF52840 (`UART.NRF52840_UART`, EasyDMA mode)
with one correction to the reception: a byte that arrives while the receive buffer is full waits
in the receive FIFO until the next `STARTRX`, as on the chip.

`tessera.repl` registers it as `uarte0` (`0x40002000`, IRQ 2, the debug UART) and `uarte1`
(`0x40028000`, IRQ 40), and moves Renode's `uart0` and `uart1` to free addresses, where they stay
unused: a platform description cannot change the type of a peripheral that the Renode platform
declares.

## Defect of Renode 1.17

In EasyDMA mode, Renode's model stops its DMA transfers only while `EVENTS_ENDRX` is set: it does
not compare `RXD.AMOUNT` with `RXD.MAXCNT`. The interrupt-driven API of the Zephyr UARTE driver
(`uarte_nrfx_fifo_read`) receives byte by byte into a 1-byte buffer: at each ENDRX it clears the
event, reads the byte, then triggers `STARTRX`. A byte that arrives between the clear and
`STARTRX` is written at `RXD.PTR + 1`, past the buffer; `RXD.AMOUNT` becomes 2 and no ENDRX is
raised. `STARTRX` then sets `RXD.AMOUNT` back to 0, and the driver never sees the byte. The byte
past the buffer also overwrites the RAM that follows it.

Renode delivers the bytes of a host terminal (`CreateUartPtyTerminal`) at the synchronisation
points of the machine, so the window opens only when one falls between those two instructions:
rarely, and more often on a loaded host. It made smpmgr uploads to the serial recovery test build
of MCUboot time out now and then in CI: MCUboot drops a line whose CRC is wrong without an answer,
and smpmgr waits for one.

## Sources

- nRF52840 Product Specification, UARTE chapter: the receiver runs until `STOPRX`; bytes that
  cannot be moved to RAM wait in an internal RX FIFO (with flow control, RTS goes inactive when
  only four more bytes fit), and data received while that FIFO is full is lost. `RXD.AMOUNT` is
  the number of bytes transferred in the last transaction.
- The source of `NRF52840_UART` and `UARTBase` of Renode 1.17.0, and the driver
  `uart_nrfx_uarte.c` of NCS v3.4.1.

## Modelled

| Function | Behaviour |
|----------|-----------|
| Reception into a full buffer | While the UARTE is enabled and `RXD.AMOUNT` has reached a non-zero `RXD.MAXCNT`, a received byte stays in the receive FIFO. `STARTRX` sets `RXD.AMOUNT` to 0 and moves the oldest byte into the new buffer |
| Everything else | Renode's `NRF52840_UART`: the tasks, events and interrupts, the EasyDMA transmission, the bytes received with the receiver stopped dropped with a warning |

## Not modelled

- The size of the RX FIFO: it has no limit, where the chip holds a few bytes and loses the next
  ones. Renode delivers the bytes of the host many at a time, not paced by the baud rate, so a
  bounded FIFO would overrun where the chip does not.
- As in Renode's model: the timing of the line (a transmission and a reception complete at once),
  `TASKS_FLUSHRX`, `ERRORSRC`, flow control.

## Deviations from the chip

- `STARTRX` moves one waiting byte into the new buffer; the next ones follow one per received byte
  or per `STARTRX`, as in Renode's model. The 1-byte buffers of the interrupt-driven driver see no
  difference; larger buffers (asynchronous API) would be filled late.
- A byte that arrives after `STOPRX`, with the UARTE still enabled and its buffer full, waits for
  the next `STARTRX` instead of being lost.

## Monitor interface

| Member | Effect |
|--------|--------|
| `BytesKeptBeforeStartRx` | Bytes that arrived with the buffer full and `EVENTS_ENDRX` already cleared: those that Renode's model writes past the buffer. Counted since the machine was created |

## Validation

- The platform self-test (`renode/tests/tessera_platform.robot`) replays the sequence of the
  driver from the monitor: it fails with Renode's model, where the second byte lands past the
  buffer, and passes with this one.
- MCUboot serial recovery, checked once on the serial recovery test build: an SMP request in which
  every byte after the first arrived between the clear of ENDRX and `STARTRX` (a CPU hook on the
  instruction that follows the clear in `uarte_nrfx_fifo_read` injected the next byte) got no
  answer with Renode's model and a correct answer with this one, with the 22 bytes counted by
  `BytesKeptBeforeStartRx`. The hook depends on the address of that instruction in one build, so
  it is not part of the suites.
- `tests/system/boot/serial_recovery.robot` uploads images through `uarte1`.
- Not compared with the chip: the behaviour comes from the product specification.
