# STSAFE-A120 model (Renode)

`STSAFE_A120.cs` models the STSAFE-A120 secure element of the badge (STSAFA120DFSPL05, datasheet
DS14609, SPL05 profile of AN6053) on the Tessera Renode platform. It sits on the TWIM model
(`../nrf52840_twim/`) at `twim1` 0x20, and reads its supply switch control SEC_PW_CTRL (P0.17)
and its RESET line SEC_RST (P0.08) on `gpio0`.

The model is a subset of the `native_sim` emulator of the driver,
`drivers/crypto/stsafe_a120/emulator/`: what the application needs on Renode, where no USB host
drives the security key, the token or the password keyboard, and where the board has no host keys
(no session). The fidelity sheet of the emulator (`README.md` there) is the reference for what the
model shares with it; this sheet lists the subset and what differs. The device vectors of
`tests/vectors/stsafe_a120/` run against both (`tests/drivers/crypto/stsafe_a120/vectors/` with
Twister, `tests/system/crypto/stsafe_a120_vectors.robot` on Renode).

## Modelled

As in the emulator:

| Feature | Behaviour |
|---------|-----------|
| Supply and RESET | The supply follows SEC_PW_CTRL, active low; an undriven pin leaves it off (gate pull-up R27). RESET follows SEC_RST; an undriven pin holds the device in reset (pull-down R42). VCC falls to 0.3 V 50 ms after the supply is switched off |
| Power sequence | The four violations of the emulator are counted: supply on with RESET released, supply on before the discharge, supply off with RESET released, RESET released without supply |
| Readiness | Acknowledged while powered, out of reset and 20 ms (tI2C_READY, maximum) after leaving reset, which ends the response in progress and the standby wake-up |
| Frames | Command and response frames, CRC-16/X-25, status 0x01 for an invalid frame. No acknowledge during the processing time of a command (the waits of STSELib); each read returns the response from its first byte, 0x00 beyond it; no acknowledge for a read with no response. A write without data is no command |
| Commands | Echo, Reset, Generate Random (the fixed sequence of the emulator), Read and Update of the twelve zones of the SPL05 partition with their access conditions and the change to a stricter one, the counter zones refused by Update |
| Query | Product data (mask number 0x6010), data partition, private key table (the device key of slot 0, NIST P-256, present; slots 1 to 4 and 255 empty), command authorization (the seventeen records of the emulator, free, without encryption), host key slot V2 (empty) |
| Standby | Disabled by default; `SetStandby` enables it |
| Faults | `RefuseNextTransfers`, `CorruptNextResponse` |

## Not modelled

Answered with status 0x04, command code not supported: Generate Key, Generate Signature, the
symmetric key slot commands (MAC, Encrypt, Decrypt, Put attribute, Write symmetric key, Erase,
Derive keys), Write host key, and the Query tags of the symmetric key table and of the
provisioning control fields. A protected command (the three session bits) is answered with
status 0x0A, key not found: the host key slot is empty, as on the board without provisioning
data. The key pairs, the signatures and the host session are tested on `native_sim` against the
emulator.

## Differences from the emulator

| Point | Emulator | Model |
|-------|----------|-------|
| Command set | The whole set of the fidelity sheet of the emulator | The subset above |
| Processing of a frame | When the write transfer arrives | At the stop condition |
| Reset | `stsafe_a120_emulator_reset()` restores a new device | A reset of the nRF52840 releases its pins: the supply goes off and RESET low, as on the board; the data zones and their access conditions are kept. The factory state is the one of a new machine |
| Timing | Kernel clock of `native_sim` | Virtual time of the machine, at the instants of the bus phases of the TWIM model |
| Line changes | GPIO emulator callbacks | The levels of P0.17 and P0.08 are read from `gpio0` when a line changes (in a scheduled action, at the exact time) and before each address byte: a change of a pin direction alone is seen at the next access, or when `Powered` or `InReset` is read |

## Monitor and test interface

Methods and properties of `sysbus.twim1.stsafe`:

| Member | Effect |
|--------|--------|
| `SetStandby true\|false <idle ms>` | LOW POWER MODE attribute |
| `RefuseNextTransfers <count>`, `CorruptNextResponse` | Injected faults |
| `MaskNumber` | Mask number of the product data: below 0x6000 STSELib does not identify an STSAFE-A120 |
| `Powered`, `InReset` | Supply and RESET now |
| `PowerUps`, `Commands`, `InvalidFrames`, `RefusedTransfers`, `Violations` and its four counters | Statistics |

Parameters of the platform description (`renode/tessera.repl`): `gpio`, `supplyControlPin`,
`resetPin`, `dischargeMicroseconds`.

## Validation

- The device vectors pass on the model, through the TWIM model and the Zephyr drivers; a model
  without the tI2C_READY wait fails them.
- The platform self-test checks the pull levels and the wiring of the two lines.
- The application on Renode identifies the device and powers it on demand without a violation of
  the power sequence, a reset of the nRF52840 included.
- Not compared with the device yet: the points of the validation list of the emulator apply.
