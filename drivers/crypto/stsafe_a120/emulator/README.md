# STSAFE-A120 emulator

Emulator of the STSAFE-A120 secure element (datasheet DS14609) on its switched supply, for the
`native_sim` tests. It replaces the device of each `st,stsafe-a120` devicetree node on the Zephyr
I2C emulation controller, so the real driver and STSELib run against it. Tests control it through
`<tessera/drivers/stsafe_a120_emulator.h>`.

This page is the fidelity sheet of the emulator: what it models, how, and how it differs from the
real device.

## Sources

The datasheet describes the supply, RESET, tI2C_READY, the standby mode and the principles of the
host session (section 3: host keys, 32-bit MAC sequence counter, host MAC key blocked after 50 wrong
C-MACs), but not the command set. Application note AN6053 describes the SPL05 personalization of
the part of the badge (STSAFA120DFSPL05): data partition, private key slots, symmetric key slots,
host key slot empty, plaintext provisioning allowed, reprovisioning forbidden, every command free
and without encryption. The frames, the commands and the computation of the host session follow their encoding
in STSELib v1.1.11, the middleware of
STMicroelectronics that the driver uses. The emulator does not include STSELib: its constants and
its session computation are written again from the encoding, in
`<tessera/drivers/stsafe_a120_emulator.h>` and in the emulator.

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
| Address only | A write without data is acknowledged, when the device answers, and is no command: the response in progress stays |
| Processing | A command is processed when its frame is written. Until the end of its processing time, the device acknowledges no transfer: neither the read of the response nor a new command |
| Response | Kept until the next command, or until the device leaves reset. Each read returns it from its first byte; bytes read beyond its end are 0x00. A read with no response to return is not acknowledged |

### Commands

| Code | Command | Behaviour |
|------|---------|-----------|
| 0x00 | Echo | Answers the data of the command |
| 0x01 | Reset | No data. Nothing to end: the host session keeps no volatile state in the device |
| 0x02 | Generate Random | Subject 0x00 and a number of bytes (1 to 255). Answers bytes of a fixed pseudo-random sequence, restarted by the reset of the emulator |
| 0x05 | Read | Option, zone, offset and length (offsets and lengths most significant byte first). Answers the bytes of the zone. The option may change the access condition of Read (see [Data partition](#data-partition)) |
| 0x06 | Update | Option, zone, offset and the bytes to write. Writes the zone, always atomically. Refused on a counter zone. The option may change the access condition of Update |
| 0x09 | Generate MAC | Sub-command 0x03, symmetric key slot, length of the MAC and the message. Answers the MAC: CMAC of 2, 4, 8 or 16 bytes, or HMAC-SHA-256 of 16 to 32 bytes, the start of the full MAC |
| 0x0A | Verify MAC | Sub-command 0x02, slot, length of the MAC, the MAC and the message. Answers the verification result: 1 for a right MAC, 0 otherwise. A MAC shorter than the shortest MAC of the key is refused |
| 0x10 | Put attribute | Subject 0x4B (provisioning control fields of a symmetric key slot), the slot and the three bytes of the control fields. Allowed once per slot, while its change right is held: the change right is then given up, whatever the new fields say |
| 0x11 | Generate Key | Subject 0x13 (private key slot), slot, usage limit, filler (2 bytes), curve identifier (length and OID). Generates a key pair in the slot, in place of its previous one, and answers the public key: 0x04, then X and Y, each after its length |
| 0x14 | Query | One subject tag: product data (0x11), data partition (0x12), private key table (0x14), symmetric key table (0x23), command authorization (0x24), host key slot V2 (0x47) or host key provisioning control fields (0x4A); or the tag of the provisioning control fields of a symmetric key slot (0x4B) and the slot |
| 0x16 | Generate Signature | Slot, length of the digest and digest. Answers the ECDSA signature of the digest: R, then S, each after its length |
| 0x1B | Encrypt | Sub-command 0x02, symmetric key slot, then the data of the mode of its key. ECB: whole blocks; answers the encrypted blocks. CCM: nonce (13 bytes), additional data and plaintext, each after its length (2 bytes); answers the ciphertext, the tag and a counter presence byte (0). GCM: initial value, additional data and plaintext, each after its length; answers the ciphertext and the tag |
| 0x1C | Decrypt | As Encrypt, the ciphertext in place of the plaintext, followed for CCM and GCM by the tag. The length before the ciphertext of CCM counts the tag too, that of GCM does not. ECB answers the decrypted blocks; CCM and GCM answer the verification result (1 for a right tag), then the plaintext, zeros for a wrong tag |
| 0x1F 0x07 | Write host key V2 in plaintext | Three bytes of padding, the key type (0: AES-128, 1: AES-256), then the host MAC key and the host cipher key (32 or 64 bytes). Written when the control fields allow plaintext provisioning, and the slot is empty or reprovisioning is allowed. The MAC sequence counter starts at 0 |
| 0x1F 0x10 | Derive keys | HKDF-SHA-256: input key source 2 (a symmetric key slot) and the slot, HKDF flags 3 (extract and expand), the hash algorithm identifier of SHA-256 (length 9, then the OID), salt source 0 (the command), the salt and the information after their lengths, then one output description: its length (3), destination 1 (the response) and the length of the key. Answers the derived key |
| 0x1F 0x17 | Write symmetric key plaintext | Lock indicator, slot, type, mode, usage (2 bytes, the first one 0), the parameters of the mode, then the key (see [Symmetric key slots](#symmetric-key-slots)). Written when the control fields of the slot allow the plaintext method and the slot is empty |
| 0x1F 0x19 | Erase symmetric key slot | Slot. Erases its key unless the key is locked; an empty slot stays empty |

The five low bits of the first byte are the command code; 0x1F announces an extended command, whose
code is the second byte. Any other command, any other Query tag and a change of access condition in
the option of Read or Update are answered with status 0x04: not modelled.

### Host key slot and host session

| Feature | Behaviour |
|---------|-----------|
| Host key slot | Empty on a new device. Holds the key type, the host MAC key, the host cipher key, the MAC sequence counter (32 bits) and the count of consecutive wrong C-MACs. Keeps its content across power cycles: the counter is non-volatile. Tests read it with `stsafe_a120_emulator_get_host_key_slot()` and provision it directly with `stsafe_a120_emulator_provision_host_keys()` |
| Provisioning control fields | Plaintext allowed, reprovisioning forbidden, as the SPL05 profile. Tests change them with `stsafe_a120_emulator_set_host_key_provisioning()` |
| Protected command | The three high bits of the first byte set (C-MAC, R-MAC requested, host session), and a 4-byte C-MAC after the data. A command with some of these bits only is answered with status 0x04: not modelled |
| C-MAC | AES-CMAC with the host MAC key, truncated to 4 bytes, over a subject block (counter before the command, most significant byte first; subject 0x00; 0x80 and zeros to one block), then 0x00, the first bytes of the frame as sent, the length of the data (2 bytes) and the data as sent. A valid C-MAC increments the counter and clears the count of wrong ones, whatever the outcome of the command |
| Wrong C-MAC | Status 0x16, the command is not executed and the counter does not move. The 50th wrong C-MAC in a row blocks the host MAC key: any later C-MAC is answered with status 0x0B |
| Replay | A command recorded and sent again carries the C-MAC of a counter value already used: it is refused as a wrong C-MAC |
| R-MAC | Appended after the response data of a successful protected command: AES-CMAC over a subject block (counter after the command, subject 0x40), then 0x80, the first bytes, the length and the data of the command as sent, the status, the length and the data of the response as sent. Error responses carry no R-MAC |
| Encryption | AES-CBC with the host cipher key, under the AES-ECB encryption of a subject block with the counter after the command: subject 0x80 for the command data, 0xC0 for the response data. Data padded with 0x80 and zeros to whole blocks, a full block when it already fills its last block; empty response data stays empty. The MACs cover the encrypted data |
| Command authorization | One record per command modelled: free and without encryption on a new device. `stsafe_a120_emulator_set_command_authorization()` changes a record, as a reprogramming of the table would: access condition host (a valid C-MAC is needed), never, or free; command and response encryption |
| Cryptography | PSA, with each key imported as a volatile key and destroyed after the operation. The CBC chaining is done by the emulator over single AES-ECB blocks, independently of the CBC mode of PSA used by the driver |

### Data partition

The partition of the SPL05 profile (AN6053 table 4):

| Zone | Content | Size | Read | Update | Change of access conditions |
|------|---------|------|------|--------|-----------------------------|
| 0 | Device certificate | 1000 bytes | Always | Never | No |
| 1 to 4 | Data, or the certificates of the private key slots 1 to 4 | 1000 bytes | Always | Always | Yes |
| 5 to 8 | Counter zones: one-way counter (2^32 - 1 on a new device) and data | 64 bytes | Always | Always | Yes |
| 9 | Data | 5120 bytes | Always | Always | Yes |
| 10 | Data | 3072 bytes | Always | Always | Yes |
| 11 | Data | 2944 bytes | Always | Always | Yes |

Change of access condition: bit 4 of the option of Read or Update asks for it, bits 2 to 0 give the
new access condition of the operation, and bit 3 its new change right. The zone must hold the
change right, and the new access condition must be as strict as the current one or stricter, in
the order of their codes: always (0), host (1), authentication and host (6), never (7). The
command is served under the current access condition; the new one applies after it, and the change
right is kept only if it was held and asked for. Production gives the zones of the keys the host
access condition, granted to a command with a valid C-MAC only, and gives up the change right.
`stsafe_a120_emulator_set_zone_access()` changes the access conditions of a zone directly, keeping
its change rights; `stsafe_a120_emulator_get_zone_access()` reads them. Zone 0 holds the start of an X.509
certificate up to its serial number, the 11 bytes at offset 15 that STSELib reads as the device
identifier; the rest of the zone is 0. The data of a counter zone change with Decrement only, which
is not modelled: Update is refused there. Zones keep their content across power cycles. Tests read
and write them directly, without access conditions.

### Private key slots

The private key table of the SPL05 profile (AN6053 section 2):

| Slot | Content of a new device | Generate Key | Generate Signature |
|------|-------------------------|--------------|--------------------|
| 0 | Device key, P-256 | Refused | Allowed |
| 1 to 4 | Empty | Allowed, without authentication | Allowed |
| 255 | Empty: ephemeral key for key establishment | Allowed | Refused |

| Feature | Behaviour |
|---------|-----------|
| Key pairs | NIST P-256, P-384 and P-521, generated with PSA. Each key pair is a volatile PSA key that lives as long as the slot holds it, across power cycles. The backend API reads and writes the private keys with the rest of the content |
| Device key | Generated by the emulator when first needed: by a command or by the backend API. It does not match the certificate of zone 0 |
| Public key | Answered by Generate Key only, as on the device; tests read it with `stsafe_a120_emulator_get_public_key()` to check signatures |
| Signature | Deterministic ECDSA over the digest as given (RFC 6979: the nonce is derived from the key and the digest with HMAC-SHA-256, -384 or -512 for P-256, P-384 and P-521), with R and S of the size of a coordinate. The device draws a random nonce: its signatures of a digest differ, and verify the same way. The randomized ECDSA of the Oberon PSA engine, on the badge target, retries each P-521 nonce about 128 times, for many seconds on an emulated CPU |
| Usage limit | Kept, given by `stsafe_a120_emulator_get_private_key_slot()`, not enforced |
| Other curves | Brainpool, Edwards25519 and Curve25519 are refused with status 0x04: the PSA engine of `native_sim` has no EdDSA |

### Symmetric key slots

Sixteen slots, empty on a new device, as the SPL05 profile delivers them (AN6053 section 4): every
provisioning method is forbidden, and the provisioning control fields of each slot change once.

| Feature | Behaviour |
|---------|-----------|
| Provisioning control fields | Three bytes per slot: flags in the bit order that STSELib declares (bit 0 ECDHE anonymous, bit 1 wrapped anonymous, bit 2 put key, bit 3 change right, bit 4 plaintext, bit 5 derived), then two authentication key bytes, kept as written (0 on a new device). Only the plaintext method is modelled. Tests set the flags with `stsafe_a120_emulator_set_symmetric_key_provisioning()` |
| Key description | Lock indicator (0 unlocked, 1 locked, 2 erasable), slot, type (0 AES-128, 1 AES-256, 2 generic secret), mode (0 CCM, 1 CMAC, 2 ECB, 3 GCM, 4 HKDF, 5 HMAC), usage (second byte: bit 0 MAC verification, bit 1 MAC generation, bit 2 decryption, bit 3 encryption, bit 6 derivation), then the parameters of the mode: CCM tag length (4 to 16, even) and counter flags (0: no counter); GCM tag length (4, 8, 12 to 16); CMAC shortest MAC (1 to 16); HMAC shortest MAC (1 to 32) and key length; HKDF flags (bit 0: derived keys returned to the host) and key length |
| Keys | AES keys for CCM, CMAC, ECB and GCM; generic secrets of 16 to 32 bytes for HKDF and HMAC. Each key serves its mode and its usages only. Tests read a slot, its key included, with `stsafe_a120_emulator_get_symmetric_key_slot()` |
| Cryptography | PSA, with the key imported as a volatile key for each command: AES-ECB, AES-CCM and AES-GCM with the tag length of the key, AES-CMAC, HMAC-SHA-256, HKDF-SHA-256 |
| Lock indicator | A locked key is never erased; any other key is erased by Erase symmetric key slot. No key is written over a key |

### Query answers

| Tag | Answer |
|-----|--------|
| Product data | The mask identification entry (sub-tag 0x01, 3 bytes, mask number 0x6010: an STSAFE-A120 for STSELib), then a further entry with arbitrary content that the host must skip |
| Data partition | Number of zones, then per zone: index, type (0x00 data zone, 0x01 counter zone), access conditions (read change right in bit 7, read in bits 6 to 4, update change right in bit 3, update in bits 2 to 0), size and, for a counter zone, the value of its counter (4 bytes) |
| Private key table | Number of slots (6), filler, global usage limit (0xFFFF), then per slot: number, presence flag, two bytes of authorization flags (first byte: change right in bit 7; second byte: key establishment in bit 0, signature generation in bit 2, access condition of key generation in bits 5 and 4, 0 never and 1 free) and, for a slot that holds a key pair, the curve identifier as a length and an OID |
| Command authorization | No change right, number of records, then per command: its code, the extended code for an extended command, its access condition (1 free, 3 host, 0 never) and its host encryption flags (bit 1 command data, bit 0 response data) |
| Host key slot V2 | Presence flag, key type, then the MAC sequence counter, most significant byte first (6 bytes). All zero for an empty slot |
| Host key provisioning control fields | Flags in the bit order that STSELib declares (bit 0 wrapped or derived anonymous, bit 1 plaintext, bit 2 reprovision, bit 3 change right), then the authentication key slot (0) |
| Symmetric key table | Number of slots (16), then per slot a flags byte (bit 0 presence, bits 2 and 1 the lock indicator) and, for a present key, its description without lock indicator and slot: type, mode, usage (2 bytes) and the parameters of its mode |
| Symmetric key provisioning control fields | The three bytes of the slot |

### Errors

| Status | Case |
|--------|------|
| 0x01 Communication error | Invalid frame |
| 0x02 Inconsistent command data | Data of the wrong length; Read of 0 bytes; Update without bytes; Generate Random of 0 bytes; protected command shorter than a C-MAC; extended command prefix without code; host keys of the wrong length or type; a length of the OID or of the digest that does not match the data; change of access condition to an unknown or less strict one; inconsistent key description; symmetric key of another mode than the command; ECB data that is not whole blocks; MAC of a length of another mode, or shorter than the shortest MAC of the key; derived key of 0 bytes |
| 0x04 Command code not supported | Not modelled, including partial protection bits, Generate Key of another subject than a private key slot, the curves other than NIST P-256, P-384 and P-521, Put attribute of another subject, a sub-command of Encrypt, Decrypt or the MAC commands other than theirs, and Derive keys with an input key in the command, a salt in a slot, a single step, another hash, an output to a slot or several outputs |
| 0x05 Unexpected error | PSA failed in the emulator |
| 0x06 Buffer length exceeded | Read of more bytes than a response holds (751); protected response that does not fit with its padding and R-MAC; Encrypt, Decrypt or Derive keys whose response does not fit |
| 0x09 C-MAC counter maximum reached | C-MAC with the counter at 2^32 - 1 |
| 0x0A Key not found | C-MAC with an empty host key slot; Generate Signature with an empty private key slot; a command on an empty symmetric key slot |
| 0x0B Key blocked | C-MAC after the host MAC key was blocked |
| 0x10 Entry not found | No such zone, private key slot or symmetric key slot |
| 0x11 Access condition not satisfied | Read or Update not granted by the zone; change of access condition without the change right; command with access condition host without a valid C-MAC, or never; encrypted command or response without a C-MAC; Write host key in plaintext forbidden, or over provisioned keys without reprovisioning; Generate Key in the device key slot; Put attribute without the change right; Write symmetric key plaintext forbidden by the slot, or into a slot that holds a key; erase of a locked key; Derive keys from a secret whose derived keys stay in the device |
| 0x12 Wrong zone type | Update of a counter zone |
| 0x14 Boundary exceeded | Read or Update beyond the end of the zone |
| 0x16 Invalid C-MAC | Wrong C-MAC |
| 0x18 Command decryption error | Encrypted command data that is not whole blocks, or without valid padding |
| 0x1B Wrong key usage | Generate Signature with the ephemeral slot; a symmetric key without the usage of the command |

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
- `stsafe_a120_emulator_corrupt_next_response_mac()`: the next R-MAC has a wrong bit, with a
  correct CRC, as a response forged on the bus would.

## Not modelled

- The cryptographic commands other than Generate Key and Generate Signature on NIST curves and
  those of the symmetric key slots listed above: Verify Signature, Establish Key, hash, GMAC, the
  generic public key slots and the local envelope keys; the encryption in chunks (Start, Process
  and Finish encrypt or decrypt); the other ways to write a symmetric key (wrapped, ECDHE,
  derived), the CCM counter and the keys derived into a slot; the other extended commands;
  Decrement; password, life cycle, and the attributes other than the provisioning control fields
  of the symmetric key slots: the control fields of the host key slot, the command authorization
  and the authorization flags of the private key slots change only through the backend API, or
  not at all.
- The usage limit of a key pair, and the signature sessions over commands and responses.
- Host key provisioning wrapped with a key encryption key, or derived by ECDH (Establish host key);
  sessions with a remote host or with an admin key.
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
| Write without data is no command | No frame reaches the device; the device vectors probe the address this way |
| Bytes beyond the response are 0x00 | Convention |
| Status of each error case | The names of the STSELib status codes. The datasheet does not give the status of each case: refused Write host key (0x11), C-MAC without host keys (0x0A), blocked key (0x0B) are guesses |
| Processing times | The execution times that STSELib waits for on the STSAFE-A120 when it does not poll: Echo and Reset 2 ms, Generate Random 4 ms, Query 5 ms, Update 22 ms, Read 23 ms, Generate MAC and Verify MAC 23 ms, Generate Key 32 ms, Generate Signature 37 ms, whatever the curve; 2 ms for an invalid frame or a command not modelled. STSELib gives none for Write host key: 22 ms, like Update |
| Product data after the mask identification | Unknown: one arbitrary entry |
| Data partition records | The format that STSELib parses; the change rights of AN6053 in the bits that STSELib reads |
| Update of a counter zone refused (0x12) | STSELib describes the data of a counter zone as written by Decrement |
| Private key table records | The format that STSELib parses. The authorization flags in the bit order of the STSELib structure, first field in bit 0; the values of AN6053; the encoding of the access condition of key generation (0 never, 1 free) is a guess |
| Global usage limit 0xFFFF; usage limit not enforced | Neither the datasheet nor AN6053 describe the usage limits |
| Generate Key replaces the key pair of an occupied slot | Not documented; the crypto service relies on it |
| Status of the key errors | The names of the STSELib status codes: generation in the device key slot (0x11), signature with an empty slot (0x0A), with the ephemeral slot (0x1B), no such slot (0x10) |
| Command authorization | The commands of the emulator, free and without encryption as in AN6053; the record format is the one STSELib parses |
| MAC sequence counter after Write host key | 0 |
| C-MAC on a free command | Checked and counted, with an R-MAC in the response, as for a protected command. STSELib only protects the commands that the table marks, so the driver sends it on purpose (authenticated Echo) |
| Counter incremented by a valid C-MAC whatever the outcome | STSELib increments its copy for every status except a wrong C-MAC and a communication error |
| No R-MAC on an error response | STSELib checks the R-MAC of successful responses only |
| Encryption flag without a C-MAC refused | STSELib only encrypts within the host session |
| Bit order of the provisioning control fields | The bit fields of the STSELib structure, first field in bit 0 |
| Change of access condition | The bit fields of the STSELib option structures; the order of strictness of the codes and the status of each refusal are guesses. The datasheet only says that the change goes to a stricter value |
| Symmetric key table records | The format that STSELib parses for CCM, CMAC and GCM. STSELib gives no parameters for HMAC and HKDF in the table: the emulator answers those of the key description (two bytes) |
| No key written over a key | Not documented: whether an unlocked key may be written over. The crypto service never writes an occupied slot |
| Erase of an empty slot, erase of an unlocked key | Not documented: both succeed |
| Hash of HMAC | Not documented: SHA-256, whose MAC length matches the 16 to 32 bytes of STSELib |
| Length before the ciphertext of CCM Decrypt counts the tag | The encoding of STSELib; that of GCM does not |
| Processing times of the symmetric key slots | STSELib gives 23 ms for the MAC commands; Encrypt, Decrypt and Derive keys take 23 ms too, Put attribute, Write symmetric key plaintext and Erase 22 ms, like Update |
| Status of the symmetric key errors | The names of the STSELib status codes; which one the device gives in each case is a guess |

## Timing

Delays use the kernel clock (`k_uptime_ticks()`), so they advance with the simulated time of
`native_sim`. The suites set `CONFIG_SYS_CLOCK_TICKS_PER_SEC=32768`, the tick rate of the
nRF52840, so that the sub-millisecond supply rise time and the standby wake-up are modelled. A
sleep lasts at least one tick (30.5 us) longer than asked.

## Statistics

| Counter | Meaning |
|---------|---------|
| `power_ups` | The supply was switched on |
| `accepted_transfers` | Transfers acknowledged |
| `refused_transfers` | Transfers not acknowledged: device not powered, in reset or before tI2C_READY |
| `refused_while_processing` | Transfers not acknowledged during the processing of a command, and reads with no response to return |
| `refused_in_standby` | Transfers not acknowledged while the device wakes from standby |
| `refused_by_injection` | Transfers refused by `stsafe_a120_emulator_refuse_next_transfers()` |
| `commands` | Command frames processed, valid or not |
| `invalid_frames` | Command frames too short, too long or with a wrong CRC |
| `valid_c_macs` | Commands with a valid C-MAC |
| `invalid_c_macs` | Commands with a wrong C-MAC |
| `read_bytes` | Bytes of the data zones returned by Read commands |
| `supply_on_with_reset_released` | RESET was high when the supply was switched on |
| `supply_on_before_discharge` | The supply was switched on before VCC fell to 0.3 V |
| `supply_off_with_reset_released` | RESET was high when the supply was switched off |
| `reset_released_without_supply` | RESET was driven high while the supply was off |

`stsafe_a120_emulator_violations()` returns the sum of the four violation counters.
`stsafe_a120_emulator_reset()` clears the statistics and restores a new device: zone content,
access conditions and change rights, empty host key slot, provisioning control fields and command
authorization of the SPL05 profile, empty private key slots and a new device key, empty symmetric
key slots with their control fields, standby disabled, no response, no injected fault.

## Content across restarts

`stsafe_a120_emulator_get_content()` gives everything that a power loss keeps: the zones with their
access conditions, the host key slot, the symmetric key slots, and the private key slots with their
private keys. `stsafe_a120_emulator_set_content()` starts the emulator again with it, for example
in a new `native_sim` process (`tests/common/emulator_storage/`). The command authorization
records, the mask number and the standby mode are not in the content: they start as on a new
device. The state of the random byte generator is, so that the random bytes do not repeat after a
restart.

## Test pairing at start-up

With `CONFIG_TESSERA_STSAFE_A120_EMULATOR_TEST_PAIRING`, the emulator starts paired: before
`main()` runs, `stsafe_a120_emulator_test_pairing.c` writes fixed test host keys (AES-128) in the
emulated provisioning data and in the host key slot, with the MAC sequence counter at 0, as the
pairing of a unit in production does. The native_sim images of the end-to-end tests use it
(`app/usbip_usb_powered.conf`), so that the services use the data zones without a pairing step.
The keys are public test values; the option needs the emulated provisioning data too, so no image
of the badge has it.

With `CONFIG_TESSERA_STSAFE_A120_EMULATOR_TEST_CONFIGURATION` as well, the emulator is configured
right after the pairing, as `tessera_crypto_configure_secure_element()` leaves the device: every
symmetric key slot takes a plaintext import, and the data zones 1–4 and 9–11 are written only with
the host session. The security key keeps its master secret in a symmetric key slot, so its
end-to-end tests need it (`tests/usbip/test_security_key.py`).

## Deviations from the real device

- **Exact timing.** tI2C_READY is the datasheet maximum (20 ms); the real device is usually ready
  after 4.5 ms. The processing times are the waits of STSELib, probably longer than the real ones.
  The discharge time is the board value of the power domain, not a model of the supply
  capacitance.
- **Violations do not break the emulated device.** The real device may be damaged, latch up or
  stay in reset after a violation. The emulator counts it and goes on.
- **Shared encoding.** The emulator and the driver both follow the encoding of STSELib (see
  [Sources](#sources)), the host session included: a wrong reading of the MAC inputs, of the
  initial values or of the counter would be shared.
- **The 50 wrong C-MACs are tried freely.** On the real device the block is permanent: a test of
  it destroys the host session of the part.

## Validation against the real device

Not validated yet: the emulator was written before the first prototype. On the bench:

- the rise time, the discharge time and tI2C_READY are measured, and the devicetree, the emulator
  and this sheet are corrected where they differ;
- a logic analyser capture of Echo, Query and Read checks the frame format, the CRC and its byte
  order, the absence of acknowledge during processing and the repeated read of a response;
- the product data, the data partition and the command authorization of the part are queried, and
  the emulator takes the same layout;
- the processing time of each command is measured;
- with the LOW POWER MODE attribute set, the wake-up from standby is checked;
- on a development unit paired with the development host keys: the host key slot and its counter
  after Write host key, an authenticated Echo (accepted on a free command, its C-MAC and R-MAC
  bytes in a logic analyser capture, decoded with the known keys), the counter after a power
  cycle, and the status of a wrong C-MAC. The block after 50 wrong C-MACs is checked only on a
  part set aside for it;
- the private key table of the part (flags, global usage limit), a key pair generated in slot 4
  and its signatures, the replacement of the key pair of an occupied slot, the processing times
  of Generate Key and Generate Signature on each curve, the effect of the usage limit, and whether
  Edwards25519 key pairs sign with the authorization flags of SPL05;
- a Read and an Update with a C-MAC on a zone whose access conditions are always granted, and the
  change of the access conditions of a zone to host;
- the symmetric key table and the provisioning control fields of the part; in one slot, the
  plaintext method allowed, a key of each mode written, its table record (the parameters of HMAC
  and HKDF), its results against PSA (the hash of HMAC), the processing times, and whether an
  unlocked key is written over or erased (the hardware suite prints them).
