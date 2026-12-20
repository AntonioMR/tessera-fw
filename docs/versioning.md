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
| Tool | `scripts/firmware_version.py show` |

---

## 1. Version and policy

The version is **version.subversion.revision**, written as a semantic version MAJOR.MINOR.PATCH:

| Field | Range | Raised when |
|-------|-------|-------------|
| Version | 0 to 99 | A release breaks compatibility with the host: a command group of the management interface, the format of the NFC content, settings without a migration |
| Subversion | 0 to 99 | A release adds functions and stays compatible. Returns to 0 when the version rises |
| Revision | 0 to 255 | Every other release of the line. Returns to 0 when the subversion or the version rises |

- The USB device release holds the version and the subversion in two decimal digits each, hence
  99. The build of Zephyr refuses a revision above 255: after that, the subversion rises.
- The version changes only in releases. Between two releases, every build carries the version of
  the last change of the file; its identity (section 4) tells the builds apart.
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

## 5. Release

1. Raise the version in `app/VERSION` (section 1): the revision for a release of the same line.
2. If MCUboot changed since the last release, raise `SB_CONFIG_TESSERA_MCUBOOT_VERSION` by one in
   `app/sysbuild.conf`.
3. Commit, and tag the commit `v<version>.<subversion>.<revision>`, for example `v0.1.1`.
4. Build the release from the tag on the offline signing machine
   ([key_management.md](key_management.md) §4.3).

## 6. Development units

A development unit keeps the counters of b0 and MCUboot like a product does:

- Builds with the same version have the same security counter, and MCUboot accepts an equal
  counter: switching between branches of the same version needs nothing.
- Once a unit has run a higher version, MCUboot refuses every image of a lower one, for example a
  branch that does not have the release yet: rebase the branch, or erase the security counter of
  MCUboot (flash page `0xFF000`) with the probe. `west flash --erase` erases the whole flash, the
  counters of b0 and MCUboot included ([dev_environment_setup.md](dev_environment_setup.md) §7).
- Likewise, b0 refuses an MCUboot with a lower firmware version than one it has booted: only a
  full erase clears its counter.
