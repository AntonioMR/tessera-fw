# STSAFE-A120 emulator

Emulator of the STSAFE-A120 secure element (datasheet DS14609) on its switched supply, for the
`native_sim` tests. It replaces the device of each `st,stsafe-a120` devicetree node on the Zephyr
I2C emulation controller, so the real driver and STSELib run against it. Tests control it through
`<tessera/drivers/stsafe_a120_emulator.h>`.

This page is the fidelity sheet of the emulator: what it models, how, and how it differs from the
real device.

## Sources

The datasheet describes the supply, RESET, tI2C_READY and the standby mode, but not the command
set. The frames and the commands follow their encoding in STSELib v1.1.11, the middleware of
STMicroelectronics that the driver uses. The emulator does not include STSELib: its constants are
written again from the encoding, in `<tessera/drivers/stsafe_a120_emulator.h>`.

The emulator and the driver therefore share any error in that encoding, or in its reading. Only the
real device can reveal it (see [Validation](#validation-against-the-real-device)).

## Modelled

### Supply and reset

| Feature | Behaviour |
|---------|-----------|
| Supply | Follows the supply switch control, the `enable-gpios` line of the power domain of the node (a `power-domain-gpio`), through the GPIO emulator. A control that is not an output reads as off, like the gate pull-up of the badge (R27) |
| RESET | Follows the `reset-gpios` line. A line that is not an output reads low, like the pull-down of the badge (R42) |
| Discharge | After the supply is switched off, VCC falls to 0.3 V in the `off-on-delay-us` time of the power domain: the board value |
| Power sequence | Checked on each change of the two lines (DS14609 section 7.2). Violations are counted in the statistics: supply switched on while RESET is high, supply switched on before the discharge, supply switched off while RESET is high, RESET driven high while the supply is off |
| Readiness | The device acknowledges its address while the supply is on, RESET is high and tI2C_READY has passed since it left reset. tI2C_READY is the datasheet maximum, 20 ms |
| Leaving reset | The device leaves reset when RESET is released with the supply on, at power-up or after a RESET pulse (warm reset). It loses its volatile state: the response in progress and the standby wake-up |

### Frames

| Feature | Behaviour |
|---------|-----------|
| Command frame | Command code, data and CRC, written in one transfer. At most 752 bytes before the CRC |
| Response frame | Status, length of the data and CRC (2 bytes), data and CRC. At most 752 bytes of status and data |
| CRC | CRC-16/X-25 (polynomial 0x1021 reflected, seed and final XOR 0xFFFF) of the code or status and of the data, most significant byte first. The length field is not covered |
| Invalid frame | A frame shorter than a code and a CRC, longer than the longest frame, or with a wrong CRC is answered with status 0x01, without data |
| Processing | A command is processed when its frame is written. Until the end of its processing time, the device acknowledges no transfer: neither the read of the response nor a new command |
| Response | Kept until the next command, or until the device leaves reset. Each read returns it from its first byte; bytes read beyond its end are 0x00. A read with no response to return is not acknowledged |

### Commands

| Code | Command | Behaviour |
|------|---------|-----------|
| 0x00 | Echo | Answers the data of the command |
| 0x01 | Reset | No data. Nothing to end: the emulator models no session |
| 0x02 | Generate Random | Subject 0x00 and a number of bytes (1 to 255). Answers bytes of a fixed pseudo-random sequence, restarted by the reset of the emulator |
| 0x05 | Read | Option, zone, offset and length (offsets and lengths most significant byte first). Answers the bytes of the zone |
| 0x06 | Update | Option, zone, offset and the bytes to write. Writes the zone, always atomically |
| 0x14 | Query | One subject tag: product data (0x11), data partition (0x12) or command authorization (0x24) |

Any other command, any other Query tag and a change of access condition in the option of Read or
Update are answered with status 0x04: not modelled.

### Data partition

| Zone | Content | Size | Read | Update |
|------|---------|------|------|--------|
| 0 | Device certificate | 1024 bytes | Always | Never |
| 1 | Data | 512 bytes | Always | Always |
| 2 | Data protected by the host session | 64 bytes | Host | Host |

The emulator models no host session, so an access to zone 2 is always refused. Zone 0 holds the
start of an X.509 certificate up to its serial number, the 11 bytes at offset 15 that STSELib
reads as the device identifier; the rest of the zone is 0. Zones keep their content across power
cycles. Tests read and write them directly, without access conditions.

### Query answers

| Tag | Answer |
|-----|--------|
| Product data | The mask identification entry (sub-tag 0x01, 3 bytes, mask number 0x6010: an STSAFE-A120 for STSELib), then a further entry with arbitrary content that the host must skip |
| Data partition | Number of zones, then index, type (data zone), access conditions (read in bits 6 to 4, update in bits 2 to 0) and size of each zone |
| Command authorization | No change right, then one record per command modelled: code, access condition free, no host encryption |

### Errors

| Status | Case |
|--------|------|
| 0x01 Communication error | Invalid frame |
| 0x02 Inconsistent command data | Data of the wrong length; Read of 0 bytes; Update without bytes; Generate Random of 0 bytes |
| 0x04 Command code not supported | Not modelled |
| 0x06 Buffer length exceeded | Read of more bytes than a response holds (751) |
| 0x10 Entry not found | No such zone |
| 0x11 Access condition not satisfied | Read or Update not granted by the zone |
| 0x14 Boundary exceeded | Read or Update beyond the end of the zone |

An error response has no data.

### Standby

Disabled by default. A test enables it with `stsafe_a120_emulator_set_standby()`, as the LOW POWER
MODE attribute would, with an idle bus time to standby. The device enters standby when the bus has
been idle for that time, counted from the end of the processing of the last command (DS14609
section 5). In standby it does not acknowledge the first transfer, which wakes it up, nor any
transfer during the wake-up time, tWAKE-STDBY (60 us typical).

### Injected faults

- `stsafe_a120_emulator_refuse_next_transfers()`: the next transfers are not acknowledged, as a bus
  fault would.
- `stsafe_a120_emulator_corrupt_next_response()`: the next response has a wrong CRC.

## Not modelled

- The cryptographic commands (key generation, signature, encryption, key establishment), the
  extended commands, the host session (C-MAC, R-MAC, encrypted commands), counter zones, password,
  life cycle and attributes (PUT_ATTRIBUTE).
- The I2C pins: the emulated bus has no pin levels, so powering the device through SDA or SCL is
  not checked. The driver checks at build time that the bus pins have no internal pull-up.
- The minimum RESET pulse (tWL), the supply current, the VCC slope and the security detectors of
  the device.

## Inferred behaviour

Neither the datasheet nor STSELib states these behaviours. They are chosen to match what STSELib
expects, or are conventions of the emulator.

| Behaviour | Basis |
|-----------|-------|
| No acknowledge while a command is processed | STSELib polls the response: it retries a read that is not acknowledged |
| Each read returns the response from its first byte | STSELib reads the first bytes of the response to learn its length, then the whole response |
| Read with no response not acknowledged | Convention |
| Bytes beyond the response are 0x00 | Convention |
| Status of each error case | The names of the STSELib status codes. The datasheet does not give the status of each case |
| Processing times | The execution times that STSELib waits for on the STSAFE-A120 when it does not poll: Echo and Reset 2 ms, Generate Random 4 ms, Query 5 ms, Update 22 ms, Read 23 ms; 2 ms for an invalid frame or a command not modelled |
| Product data after the mask identification | Unknown: one arbitrary entry |
| Data partition and command authorization | The layout of the emulator, not of the personalization of the part of the badge (STSAFA120DFSPL05), which is known only from the part itself |

## Timing

Delays use the kernel clock (`k_uptime_ticks()`), so they advance with the simulated time of
`native_sim`. The suites set `CONFIG_SYS_CLOCK_TICKS_PER_SEC=32768`, the tick rate of the
nRF52840, so that the sub-millisecond supply rise time and the standby wake-up are modelled. A
sleep lasts at least one tick (30.5 us) longer than asked.

## Statistics

| Counter | Meaning |
|---------|---------|
| `accepted_transfers` | Transfers acknowledged |
| `refused_transfers` | Transfers not acknowledged: device not powered, in reset or before tI2C_READY |
| `refused_while_processing` | Transfers not acknowledged during the processing of a command, and reads with no response to return |
| `refused_in_standby` | Transfers not acknowledged while the device wakes from standby |
| `refused_by_injection` | Transfers refused by `stsafe_a120_emulator_refuse_next_transfers()` |
| `commands` | Command frames processed, valid or not |
| `invalid_frames` | Command frames too short, too long or with a wrong CRC |
| `supply_on_with_reset_released` | RESET was high when the supply was switched on |
| `supply_on_before_discharge` | The supply was switched on before VCC fell to 0.3 V |
| `supply_off_with_reset_released` | RESET was high when the supply was switched off |
| `reset_released_without_supply` | RESET was driven high while the supply was off |

`stsafe_a120_emulator_violations()` returns the sum of the four violation counters.
`stsafe_a120_emulator_reset()` clears the statistics and restores a new device: zone content,
standby disabled, no response, no injected fault.

## Deviations from the real device

- **Exact timing.** tI2C_READY is the datasheet maximum (20 ms); the real device is usually ready
  after 4.5 ms. The processing times are the waits of STSELib, probably longer than the real ones.
  The discharge time is the board value of the power domain, not a model of the supply
  capacitance.
- **Violations do not break the emulated device.** The real device may be damaged, latch up or
  stay in reset after a violation. The emulator counts it and goes on.
- **Shared encoding.** The emulator and the driver both follow the encoding of STSELib (see
  [Sources](#sources)).

## Validation against the real device

Not validated yet: the emulator was written before the first prototype. On the bench:

- the rise time, the discharge time and tI2C_READY are measured, and the devicetree, the emulator
  and this sheet are corrected where they differ;
- a logic analyser capture of Echo, Query and Read checks the frame format, the CRC and its byte
  order, the absence of acknowledge during processing and the repeated read of a response;
- the product data, the data partition and the command authorization of the part are queried, and
  the emulator takes the same layout;
- the processing time of each command is measured;
- with the LOW POWER MODE attribute set, the wake-up from standby is checked.
