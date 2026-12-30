# LED Indication Scheme

Firmware view of the badge LEDs: the patterns the firmware shows and their priority. Requirements
FR-06, FR-07, SW-11 and FW-08 (`docs/requirements.md`) refer to this document.

## LEDs

| LED | Name | Driven by | Active when |
|-----|------|-----------|-------------|
| LED-1 | RF Presence | ST25DV energy-harvesting output, hardware only | An NFC field couples to the tag, even with the board unpowered. No firmware control |
| LED-2 | System Status | nRF52840 GPIO (`sys_led`) | Whenever the board is powered (USB or battery) |
| LED-3 | USB Session | nRF52840 GPIO (`usb_led`) | During the token session on USB, and after it until the operations in flight end. Populate option |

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
| 5 | Application start: the first entry into Run | Application state | 3 × (50 ms ON, 200 ms OFF), one-shot |
| 6 | Crypto operation in progress | Crypto activity | 200 ms ON, 200 ms OFF, repeating, up to the end of the period in progress |
| 7 | USB charging in progress | Charger state | 1000 ms ON, 1000 ms OFF, repeating |
| 7 | USB charging complete | Charger state | Solid ON |
| 7 | Charger fault | Charger state | 500 ms ON, 500 ms OFF, repeating |
| 8 | NFC event while powered: the field of a reader detected | NFC events | 5 × (50 ms ON, 50 ms OFF), one-shot per event |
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
- Erase of the user data: LED-2 shows the crypto pattern during the whole Erase state, from the
  confirmation to the reboot, whether the secure element is busy or not. Only an error
  code shows over it, and a one-shot of priority 3 ends first, such as the "accepted" of the
  confirmation. An erase that a start-up resumes after a power loss shows it from
  Init, without an "accepted". After an erase with a failed part the application enters Run, and
  the other patterns show again.
- The update reverted by the bootloader shows "refused" once the time of the application start has
  passed, whether the start was visible or not.
- NFC events: the NFC content service publishes an event when the field of a reader appears at the
  tag, and none for an appearance less than 1 s after the previous one
  (`CONFIG_TESSERA_NFC_EVENT_QUIET_TIME_MS`): a reader held near the badge, a moving hand or a
  reader that polls shows one one-shot. The tag signals neither a read nor, without VCC, the field
  going away: the one-shot marks the approach of the reader, not the end of a read. The service
  publishes no event while it is quiesced.
- Init shows nothing: the patterns start with Run, or with a resumed erase of the user data.
- Deep sleep: the extra-long press of USER shows "accepted" when the press reaches 5 s, and
  System OFF waits for the release of USER. Meanwhile LED-2 shows the held button, off past the
  discarded press threshold.
- Transient states (revert, reboot, entry into the bootloader, System OFF): a running one-shot of
  priority 3 ends, such as the accepted deep-sleep gesture when USER is released during it, then
  LED-2 turns off. The LED service reports itself quiesced once LED-3 is off too (below), within
  the quiesce timeout of the application.
- The patterns of the application stop at the reboot. MCUboot turns LED-2 off at each start
  (`CONFIG_MCUBOOT_INDICATION_LED`) and shows the bootloader pattern itself, from a lit step, in
  recovery mode and while it installs or reverts an update (the swap of the slots), in the debug
  and release images (`lib/bootloader/indication`; the durations are shared with the LED service
  in `include/tessera/led_bootloader_pattern.h`). The pattern stops with LED-2 off before MCUboot
  starts the application, when it finds no valid application, and before the supervision of
  recovery mode resets the device; a reset by serial recovery returns the pin to its reset state.
  The application always starts with LED-2 off.
- MCUboot times the steps at absolute deadlines too. On the hardware a flash erase stalls the CPU,
  about 85 ms per page, so a step during a swap can end late; the next steps keep their deadlines.
  A fault-injection panic of MCUboot during a swap loops with the interrupts enabled: the pattern
  goes on until a reset, by the watchdog when the application had started it.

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
edges of LED-2 in the complete image, each step within 2 ms. The Renode suites of the boot chain
check the bootloader pattern of MCUboot: `tests/system/boot/recovery.robot` in recovery mode,
entered with BOOT held (debug and release images), on a bootloader request of the application and
without a valid application, each step within 2 ms, and LED-2 off when recovery mode ends;
`tests/system/boot/mcuboot.robot` LED-2 lit at the start of the swap of an update and of a revert,
and off when the application starts. The NFC one-shot is checked from the field of a reader:
`tests/integration/nfc_led/` runs the ST25DV emulator, the NFC content service and the LED
service on `native_sim`, and `tests/system/nfc/nfc_events.robot` the complete image on Renode,
with the tag model: one one-shot for a pass of a reader, one for a burst, one for each pass
farther apart than the quiet time.

## LED-3: USB Session / Safe-to-Remove

The LED service drives LED-3 too (`CONFIG_TESSERA_LED_USB_SESSION`), on its own GPIO, with the
work item and the queue of LED-2. Besides the application state and the crypto activity, it
observes the state of the USB device and the commands of its CCID interface
(`usb_transport_state_channel`, `usb_transport_event_channel`), and the state of the settings
service (`settings_state_channel`).

- **ON:** the token session is open: the host has the card of the CCID interface powered on (USB
  state `SESSION_OPEN`) while the application runs, degraded or not. Do not unplug.
- **ON after the session:** once lit, LED-3 stays lit after the session while an operation is in
  flight: a crypto operation in progress (the secure element, which holds the persistent data of
  the token, of the security key and of the passwords), or changes of the settings service waiting
  to be written to the settings storage in the internal flash. Then it turns off. The wait only
  extends a lit LED-3: it never lights it.
- **OFF:** no session, and nothing left in flight since the last one. Safe to unplug.

Only the token session lights LED-3: the security key, the password keyboard and the management
interface have no session that the host opens and closes.

### Rules

- Without USB power (`DETACHED`: the cable is out) LED-3 turns off at once, without the wait: the
  badge runs on its battery, and the operations in flight end on it.
- A suspended bus (`SUSPENDED`: the host sleeps) ends the session: LED-3 turns off after the wait,
  and on again at the resume if the host still has the card powered. LED-3 draws about 4 mA
  (estimate), more than the 2.5 mA that a suspended device may take from the bus.
- Pending changes count only while the settings service is healthy: after a failed write nothing
  is in flight, and the changes may stay pending for good. LED-3 lights only after the entry into
  Run, where the settings service may write, so the changes that wait in Init (an image in test
  mode) never hold it.
- Init, Erase and Error: the token is not available, the reader has no card, so no session opens. A
  session that the Erase or the Error state ends keeps LED-3 lit for the wait only.
- Transient states (revert, reboot, entry into the bootloader, System OFF) end the session: LED-3
  stays lit for the wait only. A reboot requested during a session thus waits for the end of the
  crypto operation and for the write of the pending changes before the LED service reports itself
  quiesced.
- Commands: during the session, each command of the host on the CCID interface turns LED-3 off for
  50 ms, at most once every 100 ms: a burst of command APDUs flickers at 10 Hz, a single command
  makes one short dip. A long operation is one command: its time extensions make no pulse. No
  pulse during the wait, and the end of the session cancels a pulse in progress.
- The USB transport announces at most one command every 100 ms
  (`CONFIG_TESSERA_USB_TRANSPORT_CCID_EVENT_INTERVAL_MS`), without waiting: an announcement that
  finds no zbus buffer is lost, and so is its pulse. A command is never delayed for LED-3.

### States

| USB state | Init | Run, degraded or not | Erase, Error, transient states |
|-----------|------|----------------------|-------------------------|
| `DETACHED`: no USB power | OFF | OFF at once | OFF at once |
| `ATTACHED`, `CONFIGURED`, `SUSPENDED` | OFF | OFF, after the wait if it was ON | OFF, after the wait if it was ON |
| `SESSION_OPEN` | Cannot occur: no card | ON, with a pulse per command | OFF after the wait (no card in Erase or Error) |

### On a host

pcscd powers the card on when a client connects to it and off when the client disconnects with
`SCARD_UNPOWER_CARD`; it powers off a card that no client uses after its grace period of 5 s. The
first two rows and the parameter change are measured over USB/IP with pcscd 2.0.3
(`tests/usbip/test_token.py`); the others follow from the rules above and from the integration
tests of the service.

| Situation | LED-3 |
|-----------|-------|
| Plugged into a host where pcscd runs | pcscd powers the card on when it finds the reader, to read its answer to reset: ON for 5 s, then OFF |
| A program exchanges a few command APDUs, then disconnects | ON for the exchange: a flash of about 20 ms |
| GnuPG uses the card through scdaemon | ON while scdaemon keeps the card connected, with a dip per command |
| The session ends right after a parameter change | ON until the change is written: 1 s after the change (`CONFIG_TESSERA_SETTINGS_SERVICE_WRITE_DELAY_MS`) |
| The host resets or unconfigures the device during a signature | ON until the end of the operation |
| The cable is pulled out | OFF at once |
| The host sleeps (USB suspend) | OFF after the wait; ON again at the resume while the card stays powered |
| Security key, password keyboard or management interface only | OFF |
| Charger without a host | OFF |

### Hardware and builds

LED-3 is a populate option: a red LED with 330 Ω behind an N-MOSFET whose gate has a 510 kΩ
pull-down. The firmware drives its GPIO on every unit; on a unit without the LED the GPIO only
drives the gate. A board without the GPIO disables the `usb_led` node: the LED service then drives
LED-2 only and observes no channel of the USB transport or of the settings service. `native_sim`
and the Renode platform have `usb_led` at the pin of the board, P0.19.

A GPIO of LED-3 that is not ready fails the start of the LED service, as for LED-2, and a level
that cannot be written makes the service unhealthy. The service logs `LED-3 on` and `LED-3 off`
when the LED turns on and off, not for the pulses.

### Verification

- The unit suite of the service (`led_usb_session`) checks every USB state in every lifecycle
  state, from OFF and from ON with and without a wait, the timelines of a host and the pulses.
- The integration suite checks the edges of LED-3 on `native_sim` to the millisecond: the states
  read at the start, the session, the waits for a crypto operation and for a write, a failed
  write, the loss of USB power, the suspend, the pulses and the quiesce of a reboot. Its scenario
  `no_usb_session` runs without the `usb_led` node.
- The CCID suite of the USB transport checks the announcements: one per command, at most one per
  interval, none for the time extensions, and a busy channel that does not delay the command.
- Over USB/IP, `tests/usbip/test_token.py` checks LED-3 with pcscd: the power-on when pcscd finds
  the reader, a client that holds the card, and a pending write after the session.
- On Renode, `tests/system/led/led_usb_session.robot` checks that LED-3 stays off on battery and
  with USB power without a host.
- On the hardware: the visibility and the current of LED-3, and a session of GnuPG.
