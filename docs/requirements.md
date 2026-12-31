# Firmware Requirements

Requirements verified by the tessera-fw test suites. Tests reference these IDs through their
requirement tags (`@verifies`, `verifies:<ID>`, `pytest.mark.verifies`), and
`scripts/generate_traceability_matrix.py` builds the requirement → test matrix from them.

**Method** is the verification method: **T** test, **I** inspection (automated as a build check
where possible), **A** analysis, **D** demonstration on hardware.

Rules:

- IDs are never reused. A requirement that no longer applies stays in the list, with its text
  replaced by `Withdrawn`.
- Each table keeps the format `| ID | Method | Requirement |`, which the traceability script
  parses.

## Product requirements

Firmware-relevant requirements of the product specification, with the same IDs and text. Citations
of documents outside this repository are replaced by a neutral wording.

| ID | Method | Requirement |
|----|--------|-------------|
| FR-01 | T | The system SHALL operate as a Bluetooth Low Energy (BLE) peripheral whenever powered from USB or from the on-board Li-Po battery (if fitted). |
| FR-03 | T | The NFC tag content SHALL encode a single NDEF vCard (`text/vcard`) record containing, at minimum, the card owner's phone number (`TEL`) and a link to their LinkedIn profile (`URL`). The tag SHALL NOT additionally encode the LinkedIn link as a separate top-level URI or Smart Poster record, since the same link is already present on the card's printed bidi/QR code. Content SHALL be provisioned per unit during personalisation and SHOULD be rewritable over USB once deployed. |
| FR-04 | T | When connected to a host over USB, the system SHALL expose a cryptographic-token function that allows: (a) generation of asymmetric key pairs inside the secure element. (b) export of the corresponding public key. (c) encryption/decryption of host-supplied data using a key held in the secure element. The private/secret key material SHALL never be exportable in cleartext. |
| FR-05 | T | The system SHALL allow import of externally generated key material (e.g. certificates, symmetric keys) into the secure element, within the limits of the selected STSAFE-A120. |
| FR-06 | T | The system SHALL provide a visual (LED) indication while an NFC transaction is in progress, per the LED-1 and LED-2 NFC-event behaviour defined in the LED indication scheme (`docs/led_indication_scheme.md`). |
| FR-07 | T | The system SHALL provide visual (LED) indication of application state (BLE advertising/connected, crypto operation, bootloader/DFU, charging, error) per the LED-2 pattern table of the LED indication scheme (`docs/led_indication_scheme.md`), and of USB session/mount state via LED-3 per the same scheme. |
| FR-08 | I, T | The system SHALL provide a RESET function, activated by a dedicated lateral-actuation mechanical microswitch. |
| FR-09 | T | The system SHALL provide a BOOTLOADER-entry function, activated by a second lateral-actuation mechanical microswitch. This function SHALL only be honored while the system is powered from USB. |
| FR-10 | T | The bootloader SHALL cryptographically verify the authenticity and integrity of the application image before jumping to it, and SHALL refuse to boot an image that fails verification. |
| FR-11 | T | The bootloader SHALL support secure installation of new, signed application images delivered over USB while in bootloader mode. |
| FR-12 | T | When a Li-Po battery is fitted and USB power is present, the system SHALL charge the battery. |
| FR-13 | T | The secure element SHALL be reachable by the on-board SoC over its local I2C bus, and, via the SoC's native USB interface, by the host PC, so that cryptographic-token operations are available from the PC side. |
| FR-14 | T | When connected to a host over USB, the system SHALL act as a FIDO2 security key (CTAP 2.1, with CTAP1/U2F for older relying parties) over USB HID, usable without a vendor driver by web browsers and by host software built on libfido2. Each registration and authentication SHALL require user presence, confirmed on a card button. |
| FR-15 | T | When connected to a host over USB, the system SHALL store up to two user passwords and, on the button gesture assigned to each, type the selected password as a USB HID keyboard with a configurable keyboard layout (default: Spanish, Spain). The passwords SHALL be stored in the secure element, SHALL be writable through the USB management interface only, and SHALL never be readable back. |
| NFR-01 | A | Quiescent and active current consumption SHALL be minimized in every operating mode. DC-DC converters and/or LDOs SHALL be selected primarily on the basis of their quiescent current (Iq) at the relevant load points. |
| NFR-03 | T | In battery-powered BLE idle/advertising mode, total board current SHALL NOT exceed 80 µA average under typical operation (no active BLE connection), and SHALL NOT exceed 100 µA average under the contingency case of an active BLE connection (not expected in normal operation). Transient boot-time current (≤ 1 mA, < 1 s, on voluntary or involuntary reset) is excluded from this average and is not a design driver. These figures assume the STSAFE-A120 secure element is unpowered during battery-only operation. |
| NFR-04 | T | Cryptographic operations (key generation, sign, encrypt/decrypt) SHALL complete within the timing envelope specified for the STSAFE-A120, without host-side timeouts under normal use. |
| NFR-05 | T | Bootloader image verification SHALL add no more than a defined, documented amount of time to cold-boot latency. |
| SW-01 | I | The embedded software SHALL run on Zephyr RTOS (via the Nordic nRF Connect SDK for the nRF52840). |
| SW-02 | T | The firmware SHALL be structured as two independently updatable images: a bootloader and an application. |
| SW-03 | T | The bootloader SHALL be based on MCUboot (or an equivalent Zephyr-integrated secure bootloader) and SHALL verify the application image's digital signature (e.g. ECDSA P-256/P-384 with SHA-256/384) before execution, rejecting unsigned or invalid images. |
| SW-04 | T | The bootloader SHALL support secure application updates, verifying the new image's signature (and anti-rollback/version information, where implemented) before activating it. |
| SW-05 | T, I | Once the product is released from development, the application image SHALL be protected against read-out (e.g. via the SoC's read-back protection mechanism and, where available, image encryption), while authorized updates through the bootloader remain possible. |
| SW-06 | T | The application SHALL implement the cryptographic-token functionality of `FR-04`/`FR-05` as an OpenPGP card application (OpenPGP Card 3.4), the security key of `FR-14` and the password keyboard of `FR-15`, each exposed to the host over the USB interface defined in `COM-04`. |
| SW-07 | T | The application SHALL implement BLE peripheral-role behaviour (advertising and GATT services) whenever powered from USB or battery. |
| SW-08 | T | The application SHALL communicate with the ST25DV over I2C to update NDEF content dynamically, support BLE OOB pairing data exchange, and handle RF activity interrupts (via GPO) when the system is powered. In unpowered (Mode 2) operation the ST25DV operates autonomously and no firmware action is required. |
| SW-09 | T | The application SHALL implement the STSAFE-A120 I2C command/response protocol, including host-key pairing/establishment and AES key-slot management, to provide the cryptographic-token services. The firmware SHALL assert the STSAFE-A120 power-switch enable before any I2C transaction, wait for the device power-up delay specified in the datasheet, and deassert the enable signal when the secure element is no longer needed. |
| SW-10 | T | The application SHALL debounce and interpret the microswitch inputs, honoring the BOOTLOADER switch only while USB power is present, per `FR-09`. |
| SW-11 | T | The software SHALL implement the LED-2 state machine per the priority table of the LED indication scheme (`docs/led_indication_scheme.md`), and SHALL drive LED-3 (USB session indicator) as defined there. Before clearing LED-3 in response to host disconnect or eject, the firmware MUST ensure any in-flight STSAFE-A120 operation or NVM write has completed or been safely aborted. |
| SW-12 | I, T | The bootloader and application SHALL use hardware-backed key storage (the SoC's ARM CryptoCell/key storage and/or the STSAFE-A120 secure element) rather than storing private key material in plain flash, wherever the platform allows. |
| SW-13 | T | A defined, versioned firmware-update procedure SHALL exist, deliverable via USB DFU while the device is in bootloader mode. |
| COM-01 | A | The BLE interface SHALL comply with the Bluetooth Core specification version supported by the nRF52840 (Bluetooth 5.0/5.x), operating in Peripheral role. |
| COM-02 | T | The NFC tag interface SHALL comply with NFC Forum NDEF specifications, operating at 13.56 MHz, implemented by the dedicated ST25DV NFC tag IC. In standalone mode the ST25DV operates as a passive tag. When powered, the SoC MAY update NDEF content and exchange data via the ST25DV I2C interface. |
| COM-03 | T | The USB interface SHALL comply with USB 2.0 Full-Speed (12 Mbps), using the nRF52840's native on-chip USB device controller. |
| COM-04 | T | The USB device SHALL be a composite device using only standard device classes, so that it operates without vendor drivers on major desktop operating systems, with four interfaces: (a) CCID exposing an OpenPGP card (ISO/IEC 7816-4 APDUs over PC/SC) for the cryptographic-token function. (b) HID with the FIDO usage page for the security key (`FR-14`). (c) HID boot keyboard for the password keyboard (`FR-15`). (d) CDC ACM for the management interface (`MU-04`, `SW-13`). |
| COM-06 | I, T | Internal communication between the SoC and the secure element SHALL use I2C per the STSAFE-A120 electrical/timing specification (Fast-mode, up to 400 kbps, 7-bit addressing). |
| COM-07 | T | The design SHALL ensure NFC-A tag operation is available without requiring an active BLE connection, and vice versa, consistent with the two operating modes defined in the System Overview. |
| COM-08 | I, T | Internal communication between the SoC and the ST25DV NFC tag IC SHALL use I2C per the ST25DV electrical/timing specification, enabling dynamic NDEF content updates, BLE OOB pairing data, and RF activity interrupt signalling. |
| MU-01 | T | Firmware updates SHALL be deliverable in the field via USB DFU without requiring disassembly or SWD access. |
| MU-02 | T | The debug/SWD edge connector SHALL remain available for factory and lab reprogramming/debugging during development and production test, independent of the application read-back-protection policy defined in `SW-05`. |
| MU-03 | T | A documented recovery path SHALL exist for a device that fails to boot a valid application, allowing it to remain in bootloader/DFU mode awaiting a new image. |
| MU-04 | T | Bootloader and application version identifiers SHALL be retrievable over USB (and, where feasible, over BLE) for maintenance and diagnostic purposes. |
| REG-06 | I | Cryptographic algorithms and key sizes used (bootloader image signing, secure-element key generation) SHALL be selected from currently recommended, non-deprecated parameter sets, and SHALL be reviewed against applicable export-control classification (e.g. EU dual-use, US EAR) before international distribution. |
| REG-08 | I, T | The firmware and hardware SHALL be designed to meet the security requirements of EN 18031-1:2024 (RED Article 3(3)(d), network protection) and EN 18031-2:2024 (RED Article 3(3)(e), personal data and privacy), within the restrictions published in Implementing Decision (EU) 2025/138. In particular, where a password or PIN is used, the user SHALL NOT be allowed to skip setting it (clauses 6.2.5.1 and 6.2.5.2). RED Article 3(3)(f) (EN 18031-3) does not apply. If the Card is placed on the EU market before 11 December 2027, conformity with Article 3(3)(d) and (e) SHALL be demonstrated as part of `REG-07`; from that date `REG-05` replaces this requirement. |
| UX-01 | D | A user SHALL be able to read the NFC tag content with a standard consumer smartphone (Android/iOS) using the native tap-to-read gesture, without installing a proprietary application. |

NFR-05 has no figure in the product specification yet. Proposed wording, with the figure of
[docs/boot_latency.md](boot_latency.md), which `tests/system/boot/boot_latency.robot` checks: "A
cold boot, from a reset or a wake-up from System OFF until the application is ready (Run state),
SHALL take no more than 1000 ms, bootloader image verification included."

## Firmware requirements

Requirements derived from the firmware architecture.

| ID | Method | Requirement |
|----|--------|-------------|
| FW-01 | I | Code outside `drivers/` and `boards/` SHALL use only upstream Zephyr APIs. nrfx, SoC registers and libraries exclusive to the nRF Connect SDK SHALL NOT be used above the driver layer. |
| FW-02 | I, T | Each zbus channel SHALL have exactly one publisher, the module that defines it. Channel messages SHALL be fixed-size structures without pointers, of at most 32 bytes. |
| FW-03 | T | Every module with its own logic SHALL run all its work on a dedicated work queue. No module SHALL use the system work queue. |
| FW-04 | T | The supervisor SHALL flag a fault when a work item runs longer than its job time limit (the default limit of its module, or a limit of its own) or when a module does not execute a ping within the ping response time, and SHALL feed the hardware watchdog only while every supervised module is healthy. |
| FW-05 | T | Every fatal fault (CPU fault, assert, stack overflow, supervision fault, watchdog expiry) SHALL be recorded in retained RAM together with the module that caused it, and reported at the next boot. |
| FW-06 | T | A module that causes K fatal resets in consecutive unstable boots SHALL be quarantined and not started. A boot that stays in Run for T seconds without a fault SHALL clear the counters. Quarantine state SHALL live in retained RAM only. |
| FW-07 | T | In the Error state the token, Crypto and BLE functions SHALL be inactive, and the state SHALL be left only by a manual reset or a bootloader request. |
| FW-08 | T | While a fault is active (Error state or a quarantined module), LED-2 SHALL show the error-code pattern identifying the highest-priority faulty module, with priority over every other indication. |
| FW-09 | T | Before System OFF or a reboot into the bootloader, the application SHALL quiesce the modules (BLE stopped, settings flushed, secure element powered off, NFC wake-up armed, LEDs off), bounded by the quiesce timeout. On timeout the reboot into the bootloader SHALL proceed and System OFF SHALL be aborted. |
| FW-10 | T | On battery power the device SHALL enter System OFF on the deep-sleep gesture, once its button is released, or after the inactivity timeout, and SHALL wake up on the BOOT or USER button, VBUS detection or an NFC RF field. |
| FW-11 | T | A settings value SHALL be written to flash only when it changes, bursts of changes SHALL be coalesced, and nothing SHALL be written periodically. Statistics, counters and fault data SHALL live in retained RAM. |
| FW-12 | T | Each runtime parameter SHALL have a Kconfig default and a valid range. A stored value SHALL override the default at boot, values outside the range SHALL be rejected, and a value SHALL be persisted only when changed through the management interface. |
| FW-13 | T | At boot the application SHALL run a self-test. An image in test mode SHALL be confirmed only when the self-test passes, and SHALL otherwise be left unconfirmed so the bootloader reverts it. A revert SHALL be reported to the application at the next start-up. |
| FW-14 | T | At boot the application SHALL compare the hardware-revision straps with the revision it was built for, and SHALL treat a mismatch as a self-test failure. |
| FW-15 | T | Image uploads over USB and BLE SHALL be accepted only while the upload window is open. The window SHALL be opened by an upload request that the user confirms on a card button, and closed after a timeout or when the upload ends. |
| FW-16 | T | The management interface over BLE SHALL be available to bonded centrals only. |
| FW-17 | T | MCUboot SHALL lock its own slots (S0, S1) against reading and writing before starting the application. Note: update images are not encrypted, so MCUboot holds no secret and the read lock is not needed; MCUboot write-protects S0 and S1 before starting the application. |
| FW-18 | T | Serial recovery SHALL reset and boot a valid application after 5 minutes without activity. A reset from the RESET button SHALL NOT enter recovery. |
| FW-19 | I, T | Release builds SHALL enable the hardware stack guard, stack canaries, the detection of null pointer accesses by the MPU and the APPROTECT lock, and SHALL have no application heap and no core dump. Every build SHALL check its signing keys before it signs: a debug build SHALL be signed with the development keys only, a release build with development keys only or with none of them, and a production build with none of them. |
| FW-20 | A | The release build SHALL use at most 80 % of RAM, and the release application image SHALL NOT exceed 90 % of the largest application image (392 KB). |
| FW-21 | T | Every thread stack SHALL keep at least 30 % free at its measured worst-case peak. A stack with less than 20 % free in the field SHALL be flagged in the diagnostic report. |
| FW-22 | T | On the transition from USB power to battery, BLE scanning SHALL stop, central-role connections SHALL be dropped, and the secure element SHALL be powered off except for on-demand use. |
| FW-23 | T | The USB management interface SHALL remain available in the Error state for diagnostics, the fault report and the bootloader request. |
| FW-24 | T | MCUboot SHALL verify the application with one of its built-in keys, a signing key and two reserve keys, and SHALL refuse an image signed with a revoked key. An application verified with a reserve key SHALL revoke every key before it permanently, at its first boot without an update operation, so that a reserve key replaces a compromised signing key. |
| FW-25 | T | The firmware SHALL record its security events in a persistent ring of 64 events in the settings storage and SHALL always keep the latest event. Each event SHALL carry a sequence number, the number of its start-up and its uptime, and SHALL NOT hold personal data, keys or PINs. Repetitions of an event SHALL be merged, the writes of the log SHALL be bounded by a token bucket, and nothing SHALL be written before the image is confirmed. The log SHALL be read on the management interface only while an access confirmed by the user is open. |
| FW-26 | T | The firmware SHALL erase every user data, key and PIN of the user and return to its factory default state at the request of the host, once the user has opened the access window and confirmed the erase itself on a button. An erase interrupted by a reset or a power loss SHALL be completed at the next start-up of a confirmed image. A part that cannot be erased SHALL NOT prevent the erase of the others and SHALL be reported to the host. The firmware, its anti-rollback and key revocation records, the device key and the provisioning data SHALL be kept. |
