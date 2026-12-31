# Tests

The firmware is tested at four levels. The first two are Ztest suites run by Twister on
`native_sim`. This page explains how to run them, how to add a suite, and the conventions every
suite follows.

| Level | What it tests | Where | Tools |
|-------|---------------|-------|-------|
| L1 Unit | One module in isolation, with FFF fakes for everything below it | `tests/lib/…/unit/`, `tests/drivers/…/unit/` | Ztest, Twister, FFF |
| L2 Integration | Several real modules together: drivers against their emulators, services on real drivers; the USB device on the Linux USB stack; the application driven through its shell | `tests/lib/…/integration/`, `tests/drivers/…/integration/`, `tests/integration/`, `tests/usbip/`, `tests/buttons/` | Ztest, Twister, Zephyr emulators; pytest, USB/IP and the Zephyr shell |
| L3 Virtual system | The complete image on an emulated nRF52840 | `tests/system/` | Robot Framework, Renode |
| L4 Hardware-in-the-loop | The prototype on the bench | `tests/system/`, Ztest suites tagged `needs-hw` | Robot Framework, Twister |

FFF fakes are for L1 only. A test that uses an emulator or more than one real module is an L2
test.

## Tree

```
tests/
├── common/                         shared test support (FFF globals, fakes), not a suite
│   ├── mocks/                      fake GPIO and I2C controllers and fake drivers, with their
│   │                               own unit suite
│   └── device_vectors/             replay of the device vectors on an I2C bus
├── lib/
│   ├── platform/<module>/
│   │   ├── unit/                   L1
│   │   └── integration/            L2, this module with its real dependencies
│   ├── services/<module>/          same layout
│   └── transport/<module>/         same layout
├── drivers/<class>/<driver>/
│   ├── unit/                       L1
│   ├── integration/                L2, the driver against its emulator
│   ├── vectors/                    L2, the device vectors against the emulator (and the same
│   │                               suite on Renode and on the prototype)
│   └── hardware/                   L4, the driver on the prototype (needs-hw)
├── vectors/<device>/               device vectors, YAML (tests/vectors/README.md)
├── integration/                    L2, scenarios spanning several modules
├── usbip/                          L2, the USB device of the application on the Linux USB stack
│                                   over USB/IP (pytest harness of tessera.application.usbip)
├── buttons/                        L2, the button gestures of the application, pressed through
│                                   its shell (pytest harness of tessera.application.buttons)
├── system/                         L3 and L4, Robot Framework suites and keywords
├── build/                          pytest checks on the release build output
└── host/                           pytest suites of the host scripts and tools
```

Directories are created when their first suite is added.

## Running the tests

Run every command from the **workspace root** (the directory that contains `firmware/`, `deps/`
and `.west/`). Inside the toolchain shell (`nrfutil sdk-manager toolchain launch
--ncs-version v3.4.1 --shell`) call `west` directly. From a normal terminal, prefix each command
with `nrfutil sdk-manager toolchain launch --ncs-version v3.4.1 --`.

In the [development container](../docs/development_container.md), call `west` directly and run
the Python scripts below with `test-python` instead of `python`.

All L1 and L2 suites, with coverage:

```bash
west twister -T firmware/tests -p native_sim \
  --coverage --coverage-tool gcovr --coverage-basedir firmware \
  --outdir twister-out
```

- `--coverage-basedir firmware` is required: without it gcovr only reports Zephyr files.
- The HTML report is `twister-out/coverage/index.html`.
- `twister-out/` lives at the workspace root, outside this repository.

One scenario, or one suite while developing:

```bash
west twister -T firmware/tests -p native_sim -s tessera.platform.version.unit
west build -p --no-sysbuild -b native_sim firmware/tests/lib/platform/version/unit -t run
```

`west build` needs `--no-sysbuild`: the nRF Connect SDK enables sysbuild by default, and the
`run` target only exists in a plain build.

Coverage per layer, and comparison with a previous summary:

```bash
python firmware/scripts/summarize_coverage.py summarize twister-out/coverage_summary.json \
  --output-dir twister-out/coverage-by-layer
python firmware/scripts/summarize_coverage.py compare \
  baseline/coverage_by_layer.json twister-out/coverage-by-layer/coverage_by_layer.json
```

`tessera.platform.settings.reboot` checks that the runtime parameters survive a reboot of
`native_sim`: with `CONFIG_NATIVE_SIM_REBOOT` the process starts again with the same command line,
on the same flash file (`--flash=`; not `--flash_rm`, whose removal the reboot would run), and the
reset cause tells the first start from the second. The coverage of the first start is lost: the
process image is replaced before gcov writes it. `tessera.platform.security_log.reboot` does the
same for the security event log: three events recorded at the first start are read back after the
reboot, and a fourth one takes the number of the second start-up.

Scenarios spanning several modules (L2, `tests/integration/`): each suite starts the real modules
of a flow on their emulators. `nfc_led/` (`tessera.integration.nfc_led`) runs the NFC content
service on the ST25DV emulator with the LED service, LED-2 on the GPIO emulator: the field of a
reader pulses the GPO, and LED-2 shows the NFC one-shot to the millisecond, once for a burst of
fields closer than the quiet time of the service, and not while the badge is quiesced.

`user_data_erase/` (`tessera.integration.user_data_erase`) runs the whole application on both
emulators, in rounds. Each round writes user data in every service, erases it, and compares the
content of the tag, of the secure element and of the settings partition with that of the unit
before its first use. The process then restarts, and the services must be in factory default state,
with only the event of the erase in the security log. The rounds differ in where the power is cut:
nowhere, at the start of each step, inside the steps of the secure element and of the services,
with half of the settings partition erased, and before the event of the erase. The start-up after
the cut must complete the erase before Run, except for a cut before the marker, which must leave
the user data intact, and for one after the end. In the last round the tag does not answer: the
rest is erased, the host reads the failed part, and no start-up erases again. The secure element
cannot empty a slot of a private key, so the keys of the user are replaced by others that nobody
uses, and the public halves of those stay in the annulled records of the token keys.

The part of each module in the erase is in its own suites: the steps, the failed parts, the time
limits and the resumed erase in `tests/app/unit/`; the marker and the zones of the keys in
`tests/lib/services/crypto/integration/`; the data of each service, damaged areas included, in the
integration suites of `nfc`, `password`, `security_key` and `token`; the storage and the event in
those of `settings` and `security_log`; and the commands in `tests/lib/transport/usb/management/`.
A power loss on the hardware, and the replacement of the private keys in a real secure element, are
checked on the prototype only.

USB/IP tests (L2, `tests/usbip/`): the scenario `tessera.application.usbip` (`app/sample.yaml`)
builds the debug application for `native_sim` with `app/usbip.conf` and runs the tests with the
pytest harness of Twister. The firmware exports its USB device over USB/IP, and the tests attach
it to the Linux USB stack, which enumerates it and binds its own class drivers to it, as for a
badge plugged into a USB port.

- `test_usb_device.py`: enumeration, identity (the device release, from the version of the
  build), drivers and the serial port of the management interface.
- `test_management.py`: SMP commands on the management interface, sent with smpmgr and the plugin
  of the badge command groups (`scripts/smpmgr/tessera_group.py`), as a host tool would; the
  version information among them, compared with the record of the build, and the runtime
  parameters: listed, set and reset, and in the Error state listed without changes.
- `test_security_log.py`: the security event log, read with smpmgr (`tessera log read --json`)
  once the user has opened the access window (`tessera access open`, confirmed on BOOT through the
  shell; `management_access.py`): refused while the window is closed, the vCard and a password
  changed during the session found in it, the window rejected by a multiple press. The tests count
  the events of a type and a detail, merged repetitions included: the log of the session already
  holds those of the earlier tests.
- `test_user_data_erase.py`: the erase of the user data (`tessera erase request`): refused while the
  access window is closed, rejected with a multiple press, which erases nothing, and confirmed with
  its own press of BOOT, followed by smpmgr to its end. The badge then restarts, which ends the
  firmware process: this test runs last. `tests/integration/user_data_erase/` checks what is left.
- `test_gesture_map.py`: the USB column of the gesture map for BOOT and USER, the gestures that
  act on nothing or are refused, each checked by the outcome that the application logs.
- `test_password_keyboard.py`: the passwords that the gestures of BOOT and USER type, slots 0 to 3,
  read as key events from the event device (evdev) that Linux created for the keyboard; the
  management interface lists the slots, never the passwords. Each test takes the event device for
  itself (EVIOCGRAB) before the gesture, so no key reaches the console or the desktop session of the
  host.
- The scenario `tessera.application.usbip.error` builds the application for another hardware
  revision: the self-test fails and the application enters the Error state. It runs only the
  tests marked `error_state`.
- `test_upload_window.py`: the upload window of image management. smpmgr requests the window, the
  test confirms or rejects it with BOOT or USER, then uploads a test image signed with the imgtool
  of MCUboot (without a key) to the secondary slot of the flash simulator. Uploads are refused while
  the window is closed, and a completed upload closes it. While the request is pending, a password
  gesture types nothing.
- `test_security_key.py`: the security key from two FIDO2 clients on its hidraw node, each
  verifying the attestations and the signatures: python-fido2 through `scripts/fido2_client.py`
  (run with `test-python`, JSON output, the PIN on standard input) and the libfido2 tools
  (`fido2-token`, `fido2-cred`, `fido2-assert`). GetInfo, registrations and assertions without
  and with a PIN, discoverable credentials, credential management and hmac-secret, whose outputs
  both clients must agree on. BOOT confirms each user presence. Over USB/IP the interface is
  configured once, at start-up, by the host stack of the firmware, so the 10 s window of the reset
  is over: the test checks the refusal, and the integration tests of the service the reset.
- `test_token.py`: the token through pcscd and libccid, as GnuPG and OpenSC reach a card. pcscd
  of the container starts after the attach, as root and without polkit, and finds the reader of
  the badge through the test IDs 1209:0001 that the image adds to the `Info.plist` of libccid.
  `scripts/pcsc_client.py` (pyscard, run with `test-python`, JSON output) reads the ATR and sends
  command APDUs, with the card powered again in between. A command that the token delays with the
  shell command `token latency <milliseconds>` (`CONFIG_TESSERA_TOKEN_TEST_SHELL`) is answered
  after the time extensions of the reader. In the Error state the reader has no card. LED-3
  follows the session, in the lines that the LED service logs: on at the power-on by pcscd when
  it finds the reader and off after its grace period (5 s), on while a client holds the card
  (`pcsc_client.py transmit --hold`), and kept on after the session until a parameter changed
  during it is written. Then the OpenPGP card from its first use to its factory reset: the PINs
  set with `smpmgr ... tessera token setup` and a press of BOOT, a wrong user PIN read back from
  the security event log with its retries left, the keys generated and used, with the signatures
  and the ECDH secrets checked by the `cryptography` package of the Python of the tests, the user
  interaction flag confirmed and rejected on BOOT, and the factory reset as GnuPG sends it.
- The scenario `tessera.application.usbip.usb_powered` adds `app/native_sim_shell.conf`, so that the
  tests press BOOT and USER, and `app/usbip_usb_powered.conf`: the application starts on USB power,
  the secure element is paired with test host keys and configured at start-up, the user confirmation
  and the upload window are short, and a parameter change is written after 3 s instead of 1 s. It
  runs only the tests marked `usb_powered`, and the first scenario all the others.
- Tests marked `reboots_device` end the firmware instance that the session shares, and run last.

They need:

- The virtual host controller in the host kernel: `sudo modprobe vhci-hcd`, on the host, again
  after every reboot.
- The patches of `zephyr/patches.yml` applied to the workspace (`west patch apply`): the USB/IP
  server of the Zephyr release otherwise cuts every response of the reader longer than 20 bytes.
- A privileged container with the host `/dev`
  ([development_container.md](../docs/development_container.md) §7). The TAP interface of the
  firmware network (`zeth`, 192.0.2.2; the firmware is 192.0.2.1) is created in the network
  namespace of the container, and the device nodes of the attached device come from the host.
- Root for `scripts/usbip_device.sh`, which the tests call through `sudo` (the `developer` user
  of the container has it).
- Root for `test_password_keyboard.py`, which opens the event device of the keyboard
  (`/dev/input/event*`): run Twister as root, as in CI. `test_security_key.py` opens the hidraw
  node of the security key: root too, or the access that udev gives the user of the desktop
  session of the host (uaccess). `test_token.py` starts pcscd through `sudo`; while it runs,
  pcscd also takes the other smart card readers of the host.

Without them the tests are skipped, with the reason; in CI they fail. A full Twister run includes
them, and `-e usbip` leaves them out.

```bash
west twister -T firmware/app -p native_sim -s tessera.application.usbip \
  -s tessera.application.usbip.error -s tessera.application.usbip.usb_powered --outdir twister-out
```

A manual session, for example to try a host tool on the device:

```bash
west build -p --no-sysbuild -b native_sim -d build/usbip firmware/app -- \
  -DEXTRA_CONF_FILE="debug.conf;usbip.conf"
sudo firmware/scripts/usbip_device.sh network
build/usbip/zephyr/zephyr.exe &
sudo firmware/scripts/usbip_device.sh attach    # prints the bus ID, for example 3-1
smpmgr --port /dev/ttyACM0 os echo hello
smpmgr --port /dev/ttyACM0 --plugin-path=firmware/scripts/smpmgr tessera vcard read
sudo firmware/scripts/usbip_device.sh detach
kill %1
```

The serial port is the one that Linux created for the management interface (`ls
/sys/bus/usb/devices/<bus ID>:*/tty`). smpmgr takes `--plugin-path` with an equals sign, before
the command. With the plugin and without `--line-length` or `--line-buffers`, the badge commands
send messages of up to six lines, as many as the badge buffers: enough for a whole vCard.

An image upload needs the upload window, confirmed with a short press on BOOT: build with
`app/native_sim_shell.conf` too, and type `input report 1 11 1` then `input report 1 11 0` on
the standard input of the firmware while `tessera upload-window open` waits. smpmgr uploads with
its own image group, which needs `--line-buffers 6`; over USB/IP it takes about 1 s per KB.

```bash
smpmgr --port /dev/ttyACM0 --plugin-path=firmware/scripts/smpmgr tessera upload-window open
smpmgr --port /dev/ttyACM0 --line-buffers 6 image upload image.bin
```

Limitations:

- The attached device belongs to the host kernel, not to the container: the host binds its
  drivers to it (`cdc_acm` creates `/dev/ttyACM*` on the host) and the desktop of the host sees
  it. ModemManager, with the strict filter policy of current distributions, does not probe the
  management port. With another policy, exclude the badge with a udev rule on the host, in
  `/etc/udev/rules.d/99-tessera-modemmanager.rules` (then `sudo udevadm control --reload-rules`):

  ```
  SUBSYSTEM=="tty", ATTRS{idVendor}=="1209", ATTRS{idProduct}=="0001|0002", ENV{ID_MM_CANDIDATE}="0", ENV{ID_MM_DEVICE_IGNORE}="1"
  ```

- One firmware instance with `usbip.conf` per network namespace: it needs `zeth` and port 3240 of
  192.0.2.1. Each test session holds a lock file (`tessera-usbip.lock` in the temporary
  directory), so the USB/IP scenarios of a Twister run take turns.
- A reboot of the firmware (a reset or bootloader request) ends its process, and with it the
  USB/IP connection, without closing it. Linux keeps the device attached, and closing its serial
  port then blocks in the kernel until the device is detached; closing the port takes about 1 s
  over USB/IP even while the firmware runs. In `usbip.conf` the firmware reboots 5 s after the
  response, and the reset tests detach the device as soon as smpmgr has ended. In a manual
  session, detach the device before the firmware reboots.
- The USB host stack and the USB/IP server of Zephyr are experimental.
- Latency over USB/IP: the TAP driver of native_sim checks for received frames every 1 ms, with
  ticks of 1 ms (`usbip.conf`), and Linux acknowledges each segment of the firmware at once (the
  `quickack` route of `scripts/usbip_device.sh`, since the TCP stack of the firmware holds a small
  segment until the previous one is acknowledged). A CCID command and its response then take
  about 6 ms; with the defaults, a transfer waited for 50 ms checks and delayed
  acknowledgments, and the CCID driver of pcscd gave the reader up. The speed on the badge is
  measured on hardware.
- Native simulator offloaded sockets (NSOS) cannot carry USB/IP: a connection blocks the whole
  simulation in a host `recv()`. `usbip.conf` uses the TAP interface instead.
- A device left attached after a crash: `sudo firmware/scripts/usbip_device.sh detach`. When the
  connection of a device died without closing, `usbip` cannot list the ports any more: the script
  then detaches every port in use through the driver (`/sys/devices/platform/vhci_hcd.0/detach`).

Button tests (L2, `tests/buttons/`): the scenario `tessera.application.buttons` builds the debug
application for `native_sim` with `app/native_sim_shell.conf`, which puts the Zephyr shell on the
standard input and output of the process, and starts it again for each test. The tests press
BOOT with the shell command `input report 1 11 <1|0>` and USER with `input report 1 2 <1|0>`: a
key event with the key code of the button (`INPUT_KEY_0`, `INPUT_KEY_1`), pressed or released,
which reaches the input service as a press of the gpio-keys driver does. They read the log of the
application: the battery column of the gesture map for both buttons, the deep sleep on the
extra-long press of USER at its release, and no bootloader on battery. The harness drops the
output that it has not read when the process ends, so the deep-sleep test releases USER within
the accepted one-shot of LED-2, whose end delays the power-off. `native_sim` runs in real time, so
the sleeps of a test are the times of its presses. No set-up is needed.

```bash
west twister -T firmware/app -p native_sim -s tessera.application.buttons --outdir twister-out
```

A manual session: build the same image (`-DEXTRA_CONF_FILE="debug.conf;native_sim_shell.conf"`),
run `zephyr.exe` and type the commands at the `uart:~$` prompt.

Host script tests and the traceability matrix (Python dependencies in
`scripts/requirements-traceability.txt` and `scripts/requirements-coverage.txt`):

```bash
cd firmware
python -m pytest tests/host
python scripts/generate_traceability_matrix.py --check
python scripts/generate_traceability_matrix.py --twister ../twister-out/twister.json \
  --output-dir build/traceability
```

Build checks of the release image, which `scripts/run_static_checks.sh builds` also runs (without
`--release-build` they are skipped):

```bash
cd firmware
west build -b tessera/nrf52840 -d build/tessera-release app -- -DFILE_SUFFIX=release
python -m pytest tests/build --release-build build/tessera-release
```

Renode suites (L3): the self-test of the Renode platform (`renode/tests/`, details in
[docs/renode_platform.md](../docs/renode_platform.md)) and the system suites (`system/`). Most
run the debug application built without bootloaders. The signed boot chain suites run the merged
image of the debug and release sysbuild builds and the test images of
`scripts/make_boot_test_images.py`, whose versions the suites import from the file that the script
writes with them (`versions.py`): no suite holds a version. `system/boot/boot_chain.robot` (b0
and the MCUboot images: tampered, unsigned, signed with an unprovisioned or a reserve key, older
than the monotonic counter) and `system/boot/mcuboot.robot`
(MCUboot and the application images in the primary slot, application and MCUboot updates in the
secondary slot, the versions that MCUboot and the application log at start-up, the slot that runs
after an MCUboot update among them, the security counter of the application: older updates and
images refused, the counter raised once by a permanent update, and by an update on trial at the
boot after its confirmation; and the confirmation and revert of an update on trial: a healthy update
confirmed and kept, an update failing its self-test, finding a silent secure element or hanging
reverted and the revert reported (and shown on LED-2), a programmed application failing its
self-test in Error without a
reboot loop; LED-2 lit by MCUboot during the swap of an update or a revert; and the revocation of
the MCUboot keys: an application signed with a reserve key revokes the keys before it, once, an
update signed with one only once confirmed and never when reverted, and images signed with a
revoked key are refused).
`system/boot/recovery.robot` runs the same builds: the entry into the recovery
mode of MCUboot with BOOT held at reset, with and without USB power (USER held is ignored),
through a bootloader request of the application and without a valid application, with the
bootloader pattern of LED-2, and its end on a reset or when USB power goes away, LED-2 off.
`system/boot/boot_latency.robot` runs the same builds and estimates the boot time of the hardware
from the boot milestones (NFR-05, [docs/boot_latency.md](../docs/boot_latency.md)): the largest
release application of the primary
slot (`application_full_size.hex`) within the figure on USB power and on battery, and other boots
reported without a limit. Renode has no USB host for serial recovery itself (see
[docs/renode_platform.md](../docs/renode_platform.md), section 6): `system/boot/serial_recovery.robot`
runs a third debug sysbuild build whose MCUboot serves serial recovery on `uart1`, bridged to a
host pseudo-terminal, and drives it with smpmgr: the commands, image uploads (an image older than
the security counter is refused at the next boot, an image signed with a reserve key revokes the
signing key at its first boot) and the idle timeout, shortened to a few seconds. `system/crypto/crypto_queue_stack.robot` runs a test image instead: the
integration tests of the crypto service built for the board, with the STSAFE-A120 emulator on an
emulated I2C bus (`lib/services/crypto/integration/boards/`), and checks that the peak stack use
of the Crypto queue keeps a 30 % margin. The emulator runs on that stack too, so the figure is
an upper bound. `system/security_key/security_key_queue_stack.robot` does the same for the
Security key queue, with the integration tests of the security key service
(`lib/services/security_key/integration/boards/`); they wait for timers of up to 30 s, so the
virtual time jumps ahead while the processor sleeps, and the test of the 10-minute token life is
skipped on the board. `system/token/token_queue_stack.robot` does the same for the Token queue,
with the integration tests of the token service (`lib/services/token/integration/boards/`).
`system/nfc/st25dv_vectors.robot` and `system/crypto/stsafe_a120_vectors.robot` run the vector
suites of the ST25DV and of the STSAFE-A120 built for the board against the Renode models of the
devices (see [Device vectors](#device-vectors)), and
`system/nfc/nfc_field.robot` brings an NFC reader near the badge while the application runs.
`system/nfc/nfc_events.robot` checks the RF field events of the application: a pass of a reader
shows the NFC one-shot of LED-2 and nothing else, a burst of passes one one-shot, passes farther
apart than the quiet time one each (every pulse on NFC_INT reaches the firmware), and the start-up
check of the tag waits for a reader that holds it.
`system/input/buttons.robot` presses BOOT and USER through their board inputs: the deep sleep on
the extra-long press of USER at its release, cancelled by USB power, and in Error; the bootloader
on the extra-long press of BOOT with USB power only; the gestures without action; a button held at
power-up, ignored until its release.
`system/power/power_source.robot` plugs and unplugs the USB cable, drives the charger outputs,
checks the low-power state of the idle badge on battery and the wake-up lines armed for System OFF:
BOOT, USER and NFC_INT.
`system/led/led_patterns.robot` measures the LED-2 patterns on the edges that the platform records
with their badge time, each step within 2 ms ([docs/renode_platform.md](../docs/renode_platform.md),
section 3.2): the application start, the charge in progress, complete and faulty, the held button,
a refused gesture, the accepted deep-sleep gesture (held button, accepted, off until the release
of USER, then System OFF), and the error codes of a quarantined module
and of the Error state. `system/led/led_usb_session.robot` checks that LED-3 stays off without a
token session, on battery and with USB power alone: the platform has no USB host to open one.
`system/fault/fault_handling.robot` injects faults from the test bench, with CPU hooks on functions
of the image (the badge holds no test code): a module that hangs, reset by the supervisor; a write
through a null pointer, recorded with its module; a stopped supervisor, reset by the hardware
watchdog; the quarantine of a module after 3 faults, the Error state after 3 faults of the
application, the stable boot and the RESET switch, which clear the counters.
`system/settings/settings_storage.robot` runs the settings storage of the debug boot chain on the
flash model: the schema written at the first start and read after a power loss, an unreadable
storage erased once the badge runs, and an update on trial that finds the storage unreadable,
reverted without a write to it, which the test bench checks while the badge stops at the Revert
state.
`system/security_log/security_log.robot` runs the security event log of the debug boot chain, read
in the lines that the debug image logs for each new event: a permanent update recorded at the
start-up of the new version, the state of the log kept by a reset and the events read again from
the storage after a power loss, an update on trial held until its confirmation, a reverted update
recorded without the events of the update, and the state kept across System OFF (a reset stands
for the wake-up, which Renode does not model).
A suite that runs a test image names it in its settings, and `scripts/run_renode_tests.sh` builds
it for the board without bootloaders:

```robotframework
Metadata            Test image    tests/drivers/nfc/st25dv/vectors
Metadata            Test image build    build/renode-st25dv-vectors
```

`scripts/run_renode_tests.sh` builds the images the
selected suites need (incrementally), runs every suite except the `needs-hw` tests and writes
the results to `build/renode-tests/`; CI runs the same script:

```bash
firmware/scripts/run_renode_tests.sh
firmware/scripts/run_renode_tests.sh --no-build tests/system/boot/application_start.robot
firmware/scripts/run_renode_tests.sh tests/system/boot/boot_chain.robot
```

Every system suite imports `system/resources/badge.resource`; the backend is selected with
`--variable BACKEND:<name>` (default `renode`, keywords in `system/backends/renode/`). To pass
options of your own, run the launcher by hand from the results directory:

```bash
cd firmware
west build -b tessera/nrf52840 --no-sysbuild -d build/renode app
mkdir -p build/renode-tests && cd build/renode-tests
renode-test ../../tests/system/boot/application_start.robot
```

## Adding a unit suite

Example: unit suite of the `input` service. Create `tests/lib/services/input/unit/` with:

`testcase.yaml`

```yaml
common:
  platform_allow:
    - native_sim
  integration_platforms:
    - native_sim
  tags:
    - unit
    - input

tests:
  tessera.services.input.unit: {}
```

`CMakeLists.txt`

```cmake
cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(tessera_test_input_unit)

target_sources(app PRIVATE src/test_debounce.c)
```

`prj.conf`: `CONFIG_ZTEST=y`, the Kconfig option of the module under test
(`CONFIG_TESSERA_INPUT=y`) and the Zephyr subsystems it needs (`CONFIG_GPIO=y`).

`app.overlay`: the fake devices the module uses (see [Shared fakes](#shared-fakes)).

`src/test_<topic>.c`: the tests.

The module source is not listed in `CMakeLists.txt`: it is built by the tessera Zephyr module
because the suite enables its Kconfig option. Coverage is measured on that build. A suite that
tests a module-internal header adds the module directory to its include path
(`target_include_directories`), as `tests/lib/services/nfc/unit/` does.

### Suites of a module with a work queue

A module defined with `MODULE_RUNTIME_DEFINE()` is started by the application, which a module
suite does not contain. The suite starts the module itself in its suite setup, once per image:
`module_runtime_prepare()` then `module_runtime_start()`. Before it is prepared, the module
refuses the work submitted to it (`-ENODEV`), and if its init function fails it drops it. A
module that observes `application_state_channel` needs
`app/src/application_channels.c` in the suite sources, and the suite publishes the application
states itself. Example: `tests/lib/services/nfc/integration/src/nfc_test.c`.

## Conventions

### Names

| Item | Pattern | Example |
|------|---------|---------|
| Twister scenario | `tessera.<layer>.<module>.<level>` | `tessera.services.input.unit` |
| Twister scenario, driver | `tessera.drivers.<class>.<driver>.<level>` | `tessera.drivers.nfc.st25dv.integration` |
| Twister scenario, cross-module | `tessera.integration.<scenario>` | `tessera.integration.update_confirmation` |
| Ztest suite | `<module>_<topic>` | `input_debounce` |
| Ztest test | `test_<behaviour>` | `test_boot_ignored_on_battery` |

A test name states the expected behaviour, not the function it calls. No ad-hoc abbreviations.

### Twister tags

| Tag | Meaning |
|-----|---------|
| `unit` or `integration` | Test level |
| `<module>` | Module under test, for example `input` or `st25dv` |
| `usbip` | Needs USB/IP on the runner |
| `vectors` | Replays the device vectors of `tests/vectors/` |
| `needs-hw` | Runs on the prototype only. The scenario also sets `platform_allow: tessera/nrf52840` |

### Requirement annotation

A test that verifies requirements of [docs/requirements.md](../docs/requirements.md) carries a
Doxygen comment immediately before its `ZTEST` macro:

```c
/** @verifies FW-14 */
ZTEST(version_hardware_revision, test_check_fails_on_mismatching_revision)
{
	...
}
```

- One `@verifies` line per test, IDs separated by commas.
- `scripts/generate_traceability_matrix.py` reads the annotation and links it to the Twister
  result. It fails on an unknown or withdrawn ID and on a malformed annotation.
- A test without annotation is valid: many tests verify design details, not requirements.
- A pytest test (`tests/usbip/`, `tests/buttons/`) carries a marker instead,
  `@pytest.mark.verifies("COM-04")`, linked to its JUnit result.

### Unstable tests

CI does not retry failed tests. An unstable test is fixed, or skipped with
`ztest_test_skip()` and a comment that links its tracking issue.

## Shared fakes

`tests/common/` is built into every Ztest build (`CONFIG_ZTEST=y`):

- It defines the FFF globals. **Suites must not use `DEFINE_FFF_GLOBALS`.**
- Before each test it resets the shared fakes and the FFF call history (`ZTEST_RULE`).

A fake is a devicetree node. The module under test uses the normal Zephyr API on it.

### GPIO: `tessera,fake-gpio`

```dts
#include <zephyr/dt-bindings/gpio/gpio.h>

/ {
	fake_gpio: fake-gpio {
		compatible = "tessera,fake-gpio";
		gpio-controller;
		#gpio-cells = <2>;
		status = "okay";
	};

	zephyr,user {
		hw-ver-gpios = <&fake_gpio 29 GPIO_ACTIVE_HIGH>;
	};
};
```

Header `<tessera/test/fake_gpio.h>`:

- `fake_gpio_set_input(port, value)`: raw input level of the pins, one bit per pin.
- `fake_gpio_port_get_raw_fake.return_val = -EIO`: read error.
- `fake_gpio_pin_configure_fake`, `fake_gpio_port_set_bits_raw_fake`, …: call history and
  return values of every driver API function.

### I2C: `tessera,fake-i2c`

```dts
/ {
	fake_i2c: fake-i2c {
		compatible = "tessera,fake-i2c";
		#address-cells = <1>;
		#size-cells = <0>;
		status = "okay";
	};
};
```

Header `<tessera/test/fake_i2c.h>`: every transfer reaches `fake_i2c_transfer` with the messages
and the target address. A test supplies read data with a custom fake
(`fake_i2c_transfer_fake.custom_fake`) and injects errors with
`fake_i2c_transfer_fake.return_val`.

### ST25DV: `tessera,fake-st25dv`

For the modules that use the ST25DV driver. The node replaces the `st,st25dv` node of the board.

```dts
/ {
	fake_st25dv: fake-st25dv {
		compatible = "tessera,fake-st25dv";
		status = "okay";
	};
};
```

Header `<tessera/test/fake_st25dv.h>`:

- `fake_st25dv_read_fake`, `fake_st25dv_open_session_fake`, …: call history and return values of
  every driver API function. By default every function returns 0.
- `st25dv_set_gpo_callback()` stores the callback. `fake_st25dv_trigger_gpo(dev)` calls it, as a
  GPO event would.

Mocks of the module interfaces (services, transports) are added to `tests/common/mocks/` together
with the module they mock.

## Device emulators

The L2 suites of a driver run against an emulator of the device, in
`drivers/<class>/<driver>/emulator/` next to the driver:

- The emulator is a Zephyr device emulator on the emulated bus of `native_sim`. Its devicetree
  node is the node of the real device, with the same compatible.
- Its backend API (`<tessera/drivers/<driver>_emulator.h>`) sets the device state, injects faults
  and reports transfer statistics. Only the L2 suites use it.
- Its `README.md` is the fidelity sheet: what is modelled and what is not, timing, fault injection
  and the known deviations from the real device.
- It does not count in the coverage figures (see [Coverage](#coverage)).

Emulators:

- ST25DV (`drivers/nfc/st25dv/emulator/`, suites `tests/drivers/nfc/st25dv/integration/`,
  `tests/lib/services/nfc/integration/` and `tests/integration/nfc_led/`).
- STSAFE-A120 (`drivers/crypto/stsafe_a120/emulator/`, suite
  `tests/drivers/crypto/stsafe_a120/integration/` and `tests/lib/services/crypto/integration/`):
  the power sequence on the supply switch and RESET lines, and the frames and commands of STSELib
  that the driver sends, with the data partition and the change of its access conditions, the
  private key slots and the symmetric key slots of the SPL05 profile. Its key pairs, signatures,
  AES, MAC and HKDF results are computed with PSA, which checks them in the tests too, with
  published test vectors where they exist (NIST SP 800-38A keys, RFC 5869). A suite that uses it
  has the power domain of the node in its devicetree (`power-domain-gpio`, as in
  `app/boards/native_sim.overlay`). What it models and infers is in its fidelity sheet,
  `drivers/crypto/stsafe_a120/emulator/README.md`.

A device whose interface is only GPIO lines needs no emulator of its own: its suite drives the
lines on the GPIO emulator of `native_sim` (`gpio_emul_input_set_dt()`). This is the case of the
BQ25170 charger (`tests/drivers/charger/bq25170/integration/`), whose status outputs are read
through the charger API of Zephyr.

The emulators keep their content in RAM, which a restart of `native_sim` loses. A power-loss test
that restarts the process (`CONFIG_NATIVE_SIM_REBOOT`) keeps it with
`tests/common/emulator_storage/`: include `emulator_storage.dtsi` in the overlay and
`emulator_storage.cmake` in the CMakeLists.txt, call `emulator_storage_save()` right before
`sys_reboot()`, and `emulator_storage_restore()` before the modules start again. The content goes to
a partition of the simulated flash, in the same file as the settings partition, private keys
included: test keys only. `tests/common/emulator_storage/reboot/`
(`tessera.common.emulator_storage.reboot`) checks it with a real restart.

An emulator that answers commands also has self-tests that send command frames on the bus
directly, without the driver: see
`tests/drivers/crypto/stsafe_a120/integration/src/test_emulator_commands.c`.

A driver that keeps state across the tests of a binary, such as the identification of the
STSAFE-A120 on its first call, is tested in the setup of the only suite that calls it: the setup
makes the first calls and keeps their results, and a test checks them
(`tests/drivers/crypto/stsafe_a120/integration/src/test_driver.c`).

A suite that calls STSELib sets `CONFIG_ZTEST_STACK_SIZE=4096`: STSELib keeps its frames on the
stack of the caller.

An emulator that checks a sequence also has tests that break the sequence on purpose and expect
the emulator to report it, so that a passing driver test proves something: see
`tests/drivers/crypto/stsafe_a120/integration/src/test_emulator.c`.

### Device vectors

The vectors of a device (`tests/vectors/<device>/`, YAML, format in
[tests/vectors/README.md](vectors/README.md)) describe how it answers on its bus: acknowledged
and refused transfers, returned bytes, datasheet maximum times. One Ztest suite per device replays
them, `tests/drivers/<class>/<driver>/vectors/`, without the driver: transfers through the I2C
driver of the target, control lines through its GPIO driver. The same suite runs against the
emulator on `native_sim`, against the Renode model of the device as a test image, and against the
device on a prototype, so that the three cannot drift apart.

The suite has a CMakeLists.txt that generates the tests from the vector files, and a source file
that names the device under test, its bus and lines in the devicetree
(`tests/drivers/nfc/st25dv/vectors/`):

```cmake
include(${CMAKE_CURRENT_SOURCE_DIR}/../../../../common/device_vectors/device_vectors.cmake)
tessera_device_vectors(st25dv st25dv_vectors)
```

The tests are generated at build time (`scripts/generate_device_vectors.py`, tested in
`tests/host/device_vectors/`), one per vector, named after it. No suite resets the device between
vectors: each vector leaves the device as it found it, and the setup steps wait until the device
is ready. Vectors that expect the factory state are skipped with
`CONFIG_TESSERA_DEVICE_VECTORS_FACTORY_STATE=n`, for a configured device on a prototype.

On the board the bytes of a write are copied to RAM before the transfer: the EasyDMA of the TWIM
reads RAM only, and the I2C driver would otherwise copy them to its small concatenation buffer
and refuse a long write (`-ENOSPC`). The Renode run of the ST25DV vectors found it.

Vector suites: ST25DV (`tests/drivers/nfc/st25dv/vectors/`, on Renode
`tests/system/nfc/st25dv_vectors.robot`, against `renode/models/st25dv/`) and STSAFE-A120
(`tests/drivers/crypto/stsafe_a120/vectors/`, on Renode
`tests/system/crypto/stsafe_a120_vectors.robot`, against `renode/models/stsafe_a120/`).

### Emulated provisioning data

The provisioning data of `native_sim` is a backend of the provisioning-data driver, not an
emulator: `drivers/provisioning_data/provisioning_data_emulated.c` holds the items in RAM. It is
product code and counts in the coverage. After boot no item is provisioned, as on a unit before
production. A suite selects it as the provisioning data of the system:

```dts
/ {
	chosen {
		tessera,provisioning-data = &provisioning_data;
	};

	provisioning_data: provisioning-data {
		compatible = "tessera,provisioning-data-emulated";
	};
};
```

Header `<tessera/drivers/provisioning_data_emulated.h>`: `provisioning_data_emulated_write()`
provisions an item, as production would, and `provisioning_data_emulated_erase()` erases every
item. The shared test support does not reset it: a suite erases it in its setup.

## Hardware suites

A hardware suite (L4) runs a Ztest suite on the prototype. It uses the public API of the module
only, never an emulator backend, and lives in its own `hardware/` directory: a `needs-hw`
scenario applies to every test of its directory. Its `testcase.yaml`:

```yaml
tests:
  tessera.drivers.nfc.st25dv.hardware:
    platform_allow:
      - tessera/nrf52840
    tags:
      - integration
      - st25dv
      - needs-hw
    sysbuild: true
    extra_args:
      - SB_APPLICATION_CONFIG_DIR=../../../../../app
```

- `sysbuild: true` with `SB_APPLICATION_CONFIG_DIR` builds the boot chain of the badge (b0 and
  MCUboot, signed with the keys of `app/sysbuild.conf`) around the test image.
- `prj.conf` sets `CONFIG_LOG_USE_VLA=n`, as `app/debug.conf` does: the drivers are built with
  `-Wvla`.
- CI does not build these suites. Build one locally with:

```bash
west twister -T firmware/tests/drivers/nfc/st25dv/hardware -p tessera/nrf52840 --build-only \
  --outdir twister-out-hardware
```

Suites:

- ST25DV (`tests/drivers/nfc/st25dv/hardware/`): identification of the variant of the bill of
  materials, user memory round trip.
- STSAFE-A120 (`tests/drivers/crypto/stsafe_a120/hardware/`): echo, with the time of a call that
  powers the device; serial number; the serial number is the INTEGER of 11 bytes at offset 15 of
  the device certificate, where STSELib reads it; pairing with the development host keys, an Echo
  with a C-MAC and an R-MAC, skipped on a unit that is not paired yet; private key table, with the
  P-256 device key in slot 0; a key pair generated in slot 4, with the times of Generate Key and
  Generate Signature, whose signature the unit verifies with PSA; a second key pair in the same
  slot, which must replace the first; a challenge signed by the device key, printed for a check
  against the device certificate on the host; the symmetric key table, the provisioning control
  fields of every slot and the access conditions of every zone, printed; in symmetric key slot
  15, opened to the plaintext method for good, a key of each mode (AES-ECB, AES-CCM, AES-GCM,
  HMAC, HKDF) written, checked in the table, compared with PSA on the unit, timed and erased; and
  whether an unlocked key is written over, printed. The key tests replace the key pair of slot 4
  and use symmetric key slot 15 at each run: run them on a development unit.

The provisioning data have no backend in the UICR yet: until they have one, the STSAFE-A120 suite
and the pairing tool hold the development host keys in the emulated provisioning data, in RAM.
This is the one emulated backend that a hardware suite uses.

### Pairing a development unit

`tests/drivers/crypto/stsafe_a120/pairing/` is a tool, not a test: it writes the development host
keys (`keys/dev/stsafe_a120_host_keys.txt`) in the STSAFE-A120, then checks them, then configures
the device as the crypto service does: every symmetric key slot takes keys in plaintext, and the
update of zones 1 to 4 and 9 to 11 needs the host session. The host key slot, the slots and the
zones change once, for good: run it on development units only. Its scenario is
`build_only`, so Twister never runs it, even with `--device-testing`. Build it with the boot chain
of the badge, flash the merged image and read the console:

```bash
cd firmware
west build -b tessera/nrf52840 -d build/stsafe-a120-pairing tests/drivers/crypto/stsafe_a120/pairing \
  -- -DSB_APPLICATION_CONFIG_DIR=../../../../../app
west flash -d build/stsafe-a120-pairing
```

The console shows `PAIRING OK`, or `PAIRING FAILED` and the reason, then `CONFIGURATION OK`, or
`CONFIGURATION FAILED` and the slot or zone. A unit that already holds host keys is only checked,
and the steps of the configuration already done are left alone: running the tool again does no
harm on a development unit. A
full erase of the nRF52840 (`west flash --erase` or `--recover`) does not touch the STSAFE-A120:
the unit stays paired with the development host keys.

## Coverage

- Measured with gcov on `native_sim`, over the L1 and L2 suites together.
- Only `app/`, `lib/` and `drivers/` count. Lines and branches of `LOG_*` and `__ASSERT` macros
  are excluded by Twister.
- The device emulators (`drivers/*/*/emulator/`) are test code: `excluded_paths` in
  `scripts/coverage_layers.yaml` leaves them out of the summary.
- `scripts/coverage_layers.yaml` assigns every counted file to a layer and sets the layer
  targets. A new directory under `app/`, `lib/` or `drivers/` must belong to a layer, or the
  summary fails.
- During firmware development a layer may not drop by more than 0.5 percentage points compared
  with `master` (`summarize_coverage.py compare`). The absolute targets apply afterwards
  (`summarize --enforce-targets`).

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request and on `master`, in the
[development container](../docs/development_container.md) image. The test jobs (the whole
pipeline is described in [docs/continuous_integration.md](../docs/continuous_integration.md)):

1. **twister**: all L1 and L2 suites on `native_sim` with coverage, built with the host gcc.
   Uploads the `twister-report` and `coverage-report` artefacts and writes the coverage per
   layer to the job summary.
2. **renode**: the L3 suites on Renode (`scripts/run_renode_tests.sh`). Uploads the
   `renode-report` artefact.
3. **traceability**: the host script tests, the tag validation and the traceability matrix with
   the Twister, Renode and host test results. Uploads the `traceability-matrix` artefact and
   writes the matrix to the job summary.
4. **coverage-gate**, on pull requests and pushes to `master`: compares the coverage per layer
   with the latest green run on `master` (`summarize_coverage.py compare`) and fails on a drop
   beyond the tolerance.
