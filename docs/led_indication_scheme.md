# LED Indication Scheme

Firmware view of the badge LEDs: the patterns the firmware shows and their priority. Requirements
FR-06, FR-07, SW-11 and FW-08 (`docs/requirements.md`) refer to this document.

## LEDs

| LED | Name | Driven by | Active when |
|-----|------|-----------|-------------|
| LED-1 | RF Presence | ST25DV energy-harvesting output, hardware only | An NFC field couples to the tag, even with the board unpowered. No firmware control |
| LED-2 | System Status | nRF52840 GPIO (`sys_led`) | Whenever the board is powered (USB or battery) |
| LED-3 | USB Session | nRF52840 GPIO (`usb_led`) | USB power present only. Populate option |

## LED-2: System Status

Single GPIO, on/off toggling (no PWM). Patterns are timed with delayable work items on the LED
module queue, never with busy-waits.

| State | Pattern |
|-------|---------|
| Bootloader / DFU active | 500 ms ON, 1500 ms OFF, repeating |
| Application start | 3 × (50 ms ON, 200 ms OFF), one-shot |
| NFC event while powered | 5 × (50 ms ON, 50 ms OFF), one-shot per event |
| Crypto operation in progress | 200 ms ON, 200 ms OFF, repeating |
| BLE advertising | 20 ms ON every 2000 ms |
| BLE connected | 2 × 20 ms ON every 2000 ms |
| USB charging in progress | 1000 ms ON, 1000 ms OFF, repeating |
| USB charging complete | Solid ON |
| Error | Error-code pattern, continuous (see below) |
| Idle | OFF |

### Error-code pattern

Shown continuously while a fault is active: in the Error state, and in normal operation while a
module is quarantined after repeated faults (degraded operation). The pattern identifies the
faulty module:

```
error burst (100 ms ON / 100 ms OFF for 2 s) · 1 s pause · N × (300 ms ON / 300 ms OFF) · 2 s pause · repeat
```

N identifies the highest-priority faulty module:

| N | Module |
|---|--------|
| 1 | Crypto / STSAFE-A120 |
| 2 | Token |
| 3 | Unattributable (fault outside any module, or of the application) |
| 4 | BLE |
| 5 | NFC content |
| 6 | Input |
| 7 | Password keyboard (password area of the secure element) |
| 8 | Security key (credentials: the secure element or the cryptography) |

A fault in the LED module itself cannot be shown on LED-2. It is reported over USB only.

### Priority

When several states are true at once, the highest one is shown:

1. Error (error-code pattern, also in degraded operation)
2. Bootloader / DFU
3. Crypto operation in progress
4. Charging (in progress or complete)
5. One-shot overlay (NFC event, application start): interrupts briefly, then the previous pattern
   resumes
6. BLE connected
7. BLE advertising
8. Idle (off)

## LED-3: USB Session / Safe-to-Remove

OFF whenever the board is not on USB power.

- **Solid ON:** the host has enumerated and configured the device, and the token session is open
  where applicable. Do not unplug.
- **OFF:** not on USB power, not yet enumerated, or session cleanly closed. Safe to unplug.
- Before clearing LED-3 in response to a host eject or disconnect, the firmware MUST ensure that
  any in-flight STSAFE-A120 operation or flash write has completed or been safely aborted.
- MAY overlay a brief blink during active data transfer (optional refinement, not required for the
  first release).
