# WDT model of the nRF52840 (Renode)

`NRF52840_WDT.cs` models the watchdog timer of the nRF52840 as the Zephyr driver (`wdt_nrfx`,
nrfx) uses it, with the reset behaviour of the chip: the watchdog keeps counting across a soft
reset, and only its own reset, a pin reset or a power-on reset stops it. It counts its resets of
the machine for the POWER model (`../nrf52840_power.py`), which reports them in `RESETREAS.DOG`.

`tessera.repl` registers it as `watchdog` (`0x40010000`, IRQ 16) and leaves Renode's `wdt` off
the bus (`wdt: @ none`): a platform description cannot change the type of a peripheral that the
Renode platform declares.

## Why not Renode's model

Renode 1.17 declares `Timers.NRF52840_Watchdog` at the same address. A reset of the machine
resets it, so a soft reset stops it, and nothing tells the POWER model that it reset the machine.
On the chip, the application reboots with `sys_reboot()` (a soft reset) after a fault and takes
over the watchdog that is still running; MCUboot feeds it meanwhile. Renode's model would hide a
firmware that never feeds the watchdog again after a soft reset, and the firmware would never
read the watchdog as the reset reason.

## Sources

- nRF52840 Product Specification v1.11: chapter WDT (registers, reload requests, timeout,
  `CONFIG`) and section 5.3.6.8, the reset behaviour table: a soft reset and a CPU lockup leave
  the watchdog running; a watchdog reset, a pin reset, a power-on reset and the wake-up from
  System OFF reset it.
- The MDK headers of the nRF52840 (`nrf52840.h`, `nrf52840_bitfields.h`) and the drivers
  `wdt_nrfx.c` and `nrfx_wdt.c` of NCS v3.4.1.

## Modelled

| Function | Behaviour |
|----------|-----------|
| `TASKS_START`, `RUNSTATUS` | The counter starts from `CRV`; a start while the watchdog runs is ignored |
| `CRV`, `RREN`, `CONFIG` | Stored. As on the chip, a write while the watchdog runs is ignored: nrfx writes them again when it takes over a running watchdog, so the model logs it at debug level only. A `CRV` below 15 is refused with a warning |
| `RR[0..7]`, `REQSTATUS` | A reload restarts the counter from `CRV` once every register enabled in `RREN` has received the reload value `0x6E524635`. `REQSTATUS` shows the enabled registers not yet written since the last reload |
| Timeout | `(CRV + 1)` cycles of the 32.768 kHz clock after the start or the last reload, in virtual time (scheduled action of the machine): `EVENTS_TIMEOUT` is set, then the machine is reset, at once, or two clock cycles (62 µs) later when the `TIMEOUT` interrupt is enabled, as on the chip. No reload counts after the timeout |
| `INTENSET`, `INTENCLR`, interrupt | The interrupt line follows `EVENTS_TIMEOUT` and its enable |
| Soft reset | Any other reset of the machine (`SYSRESETREQ` of the firmware, `machine Reset`): the watchdog keeps counting, with its configuration and its event |
| Watchdog, pin and power-on resets | The watchdog stops and its registers return to their reset values. Its own reset sets this state itself; the POWER model announces a pin reset or a power-on reset (its control commands 1 and 2) with `PrepareFullReset` |

## Not modelled

- `CONFIG.SLEEP` and `CONFIG.HALT`: the watchdog always counts. Renode does not stop the clock
  while the CPU sleeps, and a paused emulation stops the virtual time for the whole machine.
- The wake-up from System OFF, which Renode does not model (the CPU keeps running), and the CPU
  lockup reset.

## Deviations from the chip

- A register access by the CPU sees the virtual time of the last synchronisation point, up to one
  quantum (100 µs) earlier: a reload that falls within one quantum of the timeout may count on
  one side or the other.

## Monitor interface

| Member | Effect |
|--------|--------|
| `WatchdogResets` | Resets of the machine by the watchdog, since the machine was created. The POWER model reads it at each reset of the machine |
| `Reloads` | Reloads since the machine was created |
| `Running` | The watchdog counts (`RUNSTATUS`) |
| `PrepareFullReset()` | The next reset of the machine stops the watchdog: called by the POWER model before a pin reset or a power-on reset |

## Validation

- The platform self-test (`renode/tests/tessera_platform.robot`) drives the registers from the
  monitor: a watchdog not fed resets the machine and sets `RESETREAS.DOG`, a fed one does not, it
  keeps counting across a soft reset with its configuration write-protected, and a pin reset or a
  power-on reset stops it.
- Checked once with a probe build of the boot chain: the application takes over the watchdog
  still running after a soft reset, with the same configuration, and MCUboot feeds it in recovery
  mode (`Reloads` rises).
- `tests/system/fault/fault_handling.robot` stops the supervisor of the application, which then
  no longer feeds the watchdog: the watchdog resets the badge, and the application reads the
  watchdog as the reset reason.
- Not compared with the chip: the behaviour comes from the product specification.
