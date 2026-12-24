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

Single GPIO, on/off toggling (no PWM). The LED service (`lib/services/led`) drives it as a passive
consumer of the system state: it observes the state and event channels of the application, the
press phases of the input service, the charger state of the power service, the activity of the
crypto service, the state of the BLE transport and the events of the NFC content service, and shows
the pattern of the highest-priority state that is true. Nobody sends it pattern commands.

The steps are timed by one delayable work item on the LED queue, never by busy-waits, at absolute
deadlines: each step ends at the start of its pattern plus the durations of the steps before it,
so a late step does not delay the next ones. While nothing is shown no timer is pending, so the
idle badge never wakes up for LED-2.

### Patterns and priority

When several states are true at once, the highest one is shown (1 is the highest).

| Priority | State | Source | Pattern |
|----------|-------|--------|---------|
| 1 | Error, or degraded Run: a quarantined module or a faulty service | Error code N of the application state | Error-code pattern, repeating (below) |
| 2 | Firmware upload window open (bootloader / DFU) | Application state | 500 ms ON, 1500 ms OFF, repeating |
| 3 | Gesture accepted, confirmation confirmed | Application events | 500 ms ON, one-shot |
| 3 | Gesture refused, confirmation rejected | Application events | 2 × (100 ms ON, 100 ms OFF), one-shot |
| 3 | Update reverted by the bootloader | Application event of the start-up | As a refused gesture, 750 ms after the entry into Run |
| 3 | Button held | Press phases of the input service | OFF up to the long press threshold (1 s), ON up to the discarded press threshold (3 s), OFF after |
| 4 | Waiting for a user confirmation | Application state | 100 ms ON, 400 ms OFF, repeating |
| 5 | Application start: the entry into Run | Application state | 3 × (50 ms ON, 200 ms OFF), one-shot |
| 6 | Crypto operation in progress | Crypto activity | 200 ms ON, 200 ms OFF, repeating, up to the end of the period in progress |
| 7 | USB charging in progress | Charger state | 1000 ms ON, 1000 ms OFF, repeating |
| 7 | USB charging complete | Charger state | Solid ON |
| 7 | Charger fault | Charger state | 500 ms ON, 500 ms OFF, repeating |
| 8 | NFC event while powered: field detected, NDEF read | NFC events | 5 × (50 ms ON, 50 ms OFF), one-shot per event |
| 9 | BLE connected | BLE state | 20 ms ON, 200 ms OFF, 20 ms ON, 1760 ms OFF, repeating |
| 10 | BLE advertising | BLE state | 20 ms ON every 2000 ms |
| 11 | Idle | — | OFF |

A confirmation that times out, is cancelled or finds another request pending shows no outcome: the
waiting pattern ends with the state.

### Rules

- A pattern that stays the highest keeps its timing when other states change. A pattern that
  becomes the highest starts from its first step, also when it resumes after a one-shot.
- The one-shots of priority 3 run to their end unless an error hides them. One that started before
  the upload window opened also ends before the bootloader pattern: a confirmed upload window
  request shows "accepted", then the bootloader pattern, whose first lit step follows at once
  (LED-2 lit for 1 s).
- A one-shot that a higher pattern hides is dropped, not delayed: an event shown late would be
  misread. The application start shows over the crypto activity that the services start as soon as
  the application enters Run, and over a charge.
- Crypto: when the operation ends, a crypto pattern on show ends with its period of 400 ms in
  progress, so that it shows at least one blink. An operation that a higher pattern hides shows
  nothing.
- The update reverted by the bootloader shows "refused" once the time of the application start has
  passed, whether the start was visible or not.
- Init shows nothing: the patterns start with Run.
- Transient states (revert, reboot, entry into the bootloader, System OFF): a running one-shot of
  priority 3 ends, such as the accepted double press before System OFF, then LED-2 turns off and
  the LED service reports itself quiesced, within the quiesce timeout of the application.
- MCUboot lights LED-2 while its recovery mode runs (`CONFIG_MCUBOOT_INDICATION_LED`). The patterns
  of the application stop at the reboot.

### Error-code pattern

Shown continuously while a fault is active: in the Error state, and in normal operation while a
module is quarantined after repeated faults or a service reports a fault (degraded operation). The
pattern identifies the faulty module:

```
error burst (100 ms ON / 100 ms OFF for 2 s) · 1 s pause · N × (300 ms ON / 300 ms OFF) · 2 s pause · repeat
```

N identifies the highest-priority faulty module, the lowest code:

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
| 9 | Settings (the settings storage cannot keep the runtime parameters) |

A fault of the LED service cannot be shown on LED-2: the application gives it no error code, so it
never hides the code of another fault. A fault of its work queue (job too long, CPU fault) is
recorded with the module `led` and reported over USB with the other faults; a level that cannot
be written is logged and makes the service unhealthy.

### Verification

The unit suite of the service checks each pattern and the priority of every pair of states, the
integration suite the edges of the GPIO on `native_sim` to the millisecond, and the Renode suite
`tests/system/led/led_patterns.robot` (with the revert of `tests/system/boot/mcuboot.robot`) the
edges of LED-2 in the complete image, each step within 2 ms.

## LED-3: USB Session / Safe-to-Remove

OFF whenever the board is not on USB power.

- **Solid ON:** the host has enumerated and configured the device, and the token session is open
  where applicable. Do not unplug.
- **OFF:** not on USB power, not yet enumerated, or session cleanly closed. Safe to unplug.
- Before clearing LED-3 in response to a host eject or disconnect, the firmware MUST ensure that
  any in-flight STSAFE-A120 operation or flash write has completed or been safely aborted.
- MAY overlay a brief blink during active data transfer (optional refinement, not required for the
  first release).
