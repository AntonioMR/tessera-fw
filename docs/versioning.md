# Versioning

Every image of the badge carries the version of the firmware, and MCUboot carries a firmware
version of its own, which b0 checks. This document describes the version and its policy, where it is
written, what the build derives from it, how a release raises it, and what it means for the
development units.

| Item | Value |
|------|-------|
| Version | version.subversion.revision, in `app/VERSION` (format of the VERSION file of Zephyr) |
| Changed | by hand, in the commit of a release |
| Firmware version of MCUboot | `SB_CONFIG_TESSERA_MCUBOOT_VERSION`, in `app/sysbuild.conf` |
| Identity of a build | from git: commit, commit date, branch, changes not committed |
| Version information of an image | `struct version_info` of `<tessera/version.h>`, in every image |
| Tool | `scripts/firmware_version.py show` |

---

## 1. Version and policy

The version is **version.subversion.revision**, written as a semantic version MAJOR.MINOR.PATCH:

| Field | Range | Raised when |
|-------|-------|-------------|
| Version | 0 to 99 | A release breaks compatibility with the host: a command group of the management interface, the format of the NFC content, settings without a migration |
| Subversion | 0 to 99 | A release adds functions and stays compatible, a new runtime parameter among them. Returns to 0 when the version rises |
| Revision | 0 to 255 | Every other release of the line. Returns to 0 when the subversion or the version rises |

- The USB device release holds the version and the subversion in two decimal digits each, hence
  99. The build of Zephyr refuses a revision above 255: after that, the subversion rises.
- A runtime parameter of the settings service is compatible across versions as long as it keeps
  its name, its type and its unit and its range only widens: a new parameter is appended, and an
  older firmware ignores it after a rollback. A change of the meaning of a stored value needs a
  migration step of the settings schema, or a new version.
- The version changes only in releases. Every build carries the version written in the file at
  that moment; builds of the same version are told apart by their identity (section 4).
- `scripts/firmware_version.py` refuses a version file out of these ranges.

## 2. Where the version is written

`app/VERSION`, in the format of the VERSION file of Zephyr:

| Key | Field |
|-----|-------|
| `VERSION_MAJOR` | Version |
| `VERSION_MINOR` | Subversion |
| `PATCHLEVEL` | Revision |
| `VERSION_TWEAK` | Build number of the image header: stays 0 |
| `EXTRAVERSION` | Empty |

Every build reads the file as it stands in the working tree, changes not committed included.

From the version, the build derives:

- **The version of the image header** of the application, `version.subversion.revision+0`
  (`CONFIG_MCUBOOT_IMGTOOL_SIGN_VERSION`, set from the file by `app/Kconfig`): what
  `imgtool dumpinfo` and the image list of MCUmgr show.
- **The security counter** of the application, version × 2^24 + subversion × 2^16 + revision
  (`imgtool --security-counter auto`), which MCUboot compares with its stored counter: an image
  older than the installed one is refused (anti-rollback).

## 3. Firmware version of MCUboot

b0 boots the MCUboot of S0 or S1 with the higher firmware version of its `fw_info` structure, S0
when both are equal, and refuses one lower than its monotonic counter. The value is
`SB_CONFIG_TESSERA_MCUBOOT_VERSION` of `app/sysbuild.conf`, an integer from 1 to 32 767, given to
both MCUboot images (`CONFIG_FW_INFO_FIRMWARE_VERSION`) by `sysbuild/mcuboot_version.cmake`.

- Every release that changes MCUboot raises it by one. An MCUboot update with the same value would
  not start on a badge that runs S0: b0 would keep booting S0.
- Each raise takes one slot of the counter of b0, 240 for the life of the device
  (`SB_CONFIG_SECURE_BOOT_NUM_VER_COUNTER_SLOTS`): a release that does not change MCUboot keeps
  the value.

## 4. Identity of a build

Builds with the same version are told apart by their identity, which comes from git:

- **Commit**: its first 32 bits, 8 hexadecimal digits.
- **Commit date**: the committer date of the commit, in UTC, never the date of the build: two
  builds of the same commit carry the same date.
- **Branch**: the variable `TESSERA_BRANCH` when it is set, even empty; otherwise the branch checked
  out; none on a detached head. Characters other than letters, digits, `.`, `_` and `-` become
  `-`, and the name is cut to 31 characters.
- **Changes not committed**: any change of a tracked file, staged or not. Untracked files do not
  count. Such a build carries the version and the commit of its working tree and is marked as such.

A shallow clone has the whole identity. A source archive without git has none: its builds have no
commit, date or branch.

```bash
python3 scripts/firmware_version.py show
```

```text
version 0.1.0 (security counter 0x00010000, USB device release 0x0001)
commit 1dc48002 of 2026-12-19, branch master, no changes
```

## 5. Version information of an image

Every image, the application and both MCUboot images, carries its version information, the
60 bytes of `struct version_info` (`<tessera/version.h>`), whose layout host tools rely on:

| Offset | Size | Field | Content |
|--------|------|-------|---------|
| 0 | 4 | `magic` | `0x56534554`, "TESV" in memory |
| 4 | 1 | `layout` | 1, raised when the structure changes |
| 5 | 1 | `image` | 0 application, 1 MCUboot for S0, 2 MCUboot for S1 |
| 6 | 1 | `version` | Version |
| 7 | 1 | `subversion` | Subversion |
| 8 | 2 | `revision` | Revision |
| 10 | 2 | `flags` | Bit 0: changes not committed. Bit 1: release build. Bit 2: no commit (no git) |
| 12 | 4 | `counter` | Application: its security counter. MCUboot: its firmware version |
| 16 | 4 | `commit_date` | Committer date of the commit, seconds since 1970 (UTC) |
| 20 | 4 | `commit` | First 32 bits of the commit |
| 24 | 1 | `signing_keys` | 0 not signed by the build, 1 development keys, 2 production keys |
| 25 | 1 | `hardware_revision` | Hardware revision the image is built for |
| 26 | 2 | `reserved` | 0 |
| 28 | 32 | `branch` | Branch, terminated; empty without a branch |

- **Where:** at `VERSION_INFO_OFFSET` (0x100) from the start of the code of the image, after the
  vector table (`lib/platform/version/version_info.ld`): in the file of a signed application after
  its header (0x300 with the header of 0x200 bytes), in MCUboot at 0x8300 (S0) and 0x1C300 (S1),
  before the `fw_info` structure. An image without bootloader, which starts at the start of the
  flash, where the MPU region that catches null pointers lies, and `native_sim` keep it as an
  ordinary constant.
- **How:** `scripts/firmware_version.py generate` writes it at every build
  (`lib/platform/version/CMakeLists.txt`), and writes the source again only when it changes: a
  build without changes compiles nothing, a new commit or a change of the working tree compiles
  one file. Each image build directory also gets its record, `zephyr/tessera_version.json`.
- **Signing keys:** the verdict of the key check of sysbuild (`signing_keys.json`,
  [key_management.md](key_management.md) §3).
- **Shown:** the application logs it at start-up (`Firmware: application 0.1.0, commit 1dc48002
  of 2026-12-19, branch master, debug, no changes, development keys, hardware revision 0`), a
  debug MCUboot too (`Tessera MCUboot S0 version 1, built with 0.1.0, ...`), and the shell command
  `version` prints it in the builds with a shell. Other modules read it through the API of
  `<tessera/version.h>`.
- **Over USB:** the version command of the management interface (SMP group 105, command 0,
  read; `lib/transport/usb/usb_transport_management.h`) returns the version information of the
  application, the hardware revision of the straps and the bootloader (below), in every state of
  the application, Error included. The device release of the USB device descriptor (`bcdDevice`)
  is the version and the subversion in binary-coded decimal: `0x0001` for 0.1. The bootloader
  keeps the device release of the USB device stack it uses, the version of the Zephyr kernel.
  The plugin of smpmgr prints it, with the variant of MCUboot that an update must be:

  ```bash
  smpmgr --port /dev/ttyACM0 --plugin-path=scripts/smpmgr tessera version
  ```

**The bootloader that runs.** b0 starts the valid MCUboot with the higher firmware version, S0 when
both are equal, and invalidates for good a slot that fails its checks, a version lower than its
counter included. The application applies the same rule to the `fw_info` structures of S0 and S1,
which MCUboot leaves readable (`drivers/bootloader_slots`), and reads the version information of
the MCUboot of the slot that runs at its fixed place (`version_bootloader_read()`). The update tool
needs the slot: an MCUboot update is the variant of the slot that does not run. The application
logs both at start-up, for example after an MCUboot update to S1:

```text
Bootloader slots: S0 version 1, S1 version 2; S1 runs
Bootloader: MCUboot S1 version 2, built with 0.1.1, commit 8886381e of 2026-12-25, ...
```

## 6. Names of the images

At the end of every sysbuild build, the images are copied into `images/` of the build directory
under names that carry their version and identity (`scripts/firmware_version.py name-images`, run
by the sysbuild extension of the module). The production build gives the official names of a
release in `release/` instead.

| Images | Name |
|--------|------|
| Application, development | `tessera_<branch>_<version>_<date>_<commit>_<debug\|release>[_dirty]` |
| Application, official | `tessera_v<version>_<date>_<commit>` |
| MCUboot, development | `tessera_mcuboot_<branch>_<version>_b<N>_<date>_<commit>_<debug\|release>[_dirty]` |
| MCUboot, official | `tessera_mcuboot_v<version>_b<N>_<date>_<commit>` |

- `<version>` is version.subversion.revision, `<N>` the firmware version of MCUboot, `<date>` the
  day of the commit (`YYMMDD`, UTC), `<commit>` its first 8 hexadecimal digits. A build without a
  branch (a detached head) has `detached`; a build without git has no branch, date or commit.
- Suffixes: `.bin` the update image of the application, `.zip` the update package,
  `_merged.hex` the whole device (b0, provision data, MCUboot, application), `_provision.hex` the
  provision data; for MCUboot `_s0.bin` and `_s1.bin`, its update images for each slot, and
  `.zip`.

For example `tessera_master_0.1.0_261219_1dc48002_debug_dirty.bin` and
`tessera_mcuboot_v0.1.1_b2_261225_8886381e_s1.bin`.

## 7. Release

1. Raise the version in `app/VERSION` (section 1): the revision for a release of the same line.
2. If MCUboot changed since the last release, raise `SB_CONFIG_TESSERA_MCUBOOT_VERSION` by one in
   `app/sysbuild.conf`.
3. Commit, and tag the commit `v<version>.<subversion>.<revision>`, for example `v0.1.1`.
4. Build the release from the tag on the offline signing machine
   ([key_management.md](key_management.md) §4.3), with the `release_record.json` of the previous
   release. `scripts/build_production.py` refuses a commit without the tag of its version, and an
   MCUboot that changed since the previous release without a higher firmware version: it compares
   a digest of each MCUboot image with its version information cleared, which is the same for an
   unchanged MCUboot because the build is reproducible.
5. Publish the files of `build/production/release/`, `SHA256SUMS` and `release_record.json`
   included.

## 8. Development units

A development unit keeps the counters of b0 and MCUboot like a product does:

- Builds with the same version have the same security counter, and MCUboot accepts an equal
  counter: switching between branches of the same version needs nothing.
- Once a unit has run a higher version, MCUboot refuses every image of a lower one, for example a
  branch that does not have the release yet: rebase the branch, or erase the security counter of
  MCUboot (flash page `0xFF000`) with the probe. `west flash --erase` erases the whole flash, the
  counters of b0 and MCUboot included ([dev_environment_setup.md](dev_environment_setup.md) §7).
- Likewise, b0 refuses an MCUboot with a lower firmware version than one it has booted: only a
  full erase clears its counter.
