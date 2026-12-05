# Device test vectors

The vectors describe how an I2C device of the board answers on its bus: which transfers it
acknowledges, what it returns, and the datasheet maximum times it takes. Each device has a
directory, `tests/vectors/<device>/`, of YAML files.

The same files run against three implementations of the device, so that they cannot drift apart:

| Implementation | Target | How |
|----------------|--------|-----|
| Emulator of the device (`drivers/<class>/<driver>/emulator/`) | `native_sim` | Ztest suite `tests/drivers/<class>/<driver>/vectors/`, run by Twister |
| Renode model (`renode/models/<device>/`) | `tessera/nrf52840` on Renode | The same suite built for the board, run as a test image by a Robot suite (`tests/system/`) |
| The device on a prototype | `tessera/nrf52840` | The same suite on the bench |

The build turns the files into one Ztest test per vector (`scripts/generate_device_vectors.py`,
called by `tests/common/device_vectors/device_vectors.cmake`). The transfers go through the I2C
driver of the target, the control lines through its GPIO driver (`device_vectors.h`).

| Device | Vectors |
|--------|---------|
| ST25DV (NFC tag) | [st25dv/](st25dv/) |
| STSAFE-A120 (secure element) | [stsafe_a120/](stsafe_a120/) |

## Rules

- **Only what the device guarantees.** A vector states what the datasheet guarantees for the real
  device: a maximum time is waited in full before a transfer that must succeed, and a transfer
  that must fail is sent right after the event that makes the device busy. Behaviour that only an
  emulator shows (an inferred answer, a deviation of its fidelity sheet) stays in the emulator
  suite.
- **The device is left as found.** No suite resets the device between vectors: Renode and the
  bench cannot. A vector restores every register, memory byte and line it changes.
- **Factory state.** A vector that expects factory values (configuration, password, memory
  content) has `factory_state: true`. It is skipped when
  `CONFIG_TESSERA_DEVICE_VECTORS_FACTORY_STATE` is off, for a device on a prototype that has been
  configured. Emulators and Renode models start in their factory state.
- **Nothing irreversible.** No vector locks a register or changes a password: a prototype must
  stay usable after the suite.

## Format

### `device.yaml`

```yaml
device: ST25DV64KC                 # part described by the vectors
description: ...
addresses:                         # I2C addresses, by name (7 bits)
  user: 0x53
lines:                             # control lines, by name, driven through the GPIO driver
  low_power_down: LPD input, active high
timings:                           # datasheet maximum times, in microseconds
  write_cycle_per_row_us: 5000
  longest_write_cycle_us: 80000
setup:                             # steps run before each vector: the device ready and idle
  - line: {name: low_power_down, active: false}
  - wait: boot_after_low_power_down_us
  - ready: {address: user, within: longest_write_cycle_us}
```

The setup ends with a `ready` step, so that a vector that failed in the middle of an operation
(a write cycle, for example) does not make the next vectors fail.

The suite gives the GPIO of each line, with the flags of the devicetree: `active: true` drives
the line to its active level.

### Vector files

Every other `*.yaml` file holds vectors:

```yaml
vectors:
  - name: identification_of_the_bom_variant   # name of the Ztest test, prefixed with test_
    description: ...
    factory_state: false                      # optional, default false
    steps:
      - write_read: {address: system, write: "00 14", read: "FF 07 03 51 ?? ?? ?? ?? ?? 53 02 E0 ??"}
```

Each step is a mapping with one key, its type:

| Step | Arguments | Checks |
|------|-----------|--------|
| `write` | `address`, `data` | The device acknowledges the transfer (or not, with `acknowledged: false`) |
| `read` | `address`, `read` | Read `read` bytes in one transfer and compare them |
| `write_read` | `address`, `write`, `read` | Write, repeated start, read, compare |
| `probe` | `address` | Address only: the device acknowledges it (or not, with `acknowledged: false`) |
| `ready` | `address`, `within` | Address only, every 100 µs, until the device acknowledges it; it must within `within` (microseconds or a timing name) |
| `wait` | microseconds, or the name of a timing of `device.yaml` | — |
| `line` | `name`, `active` | Drives a control line |

- `address` is a name of `device.yaml` or a number.
- Bytes are hexadecimal pairs separated by spaces. In expected bytes, `??` matches any value.
- A transfer that must not be acknowledged takes `acknowledged: false`. A read that must fail
  gives `length` instead of `read`.
