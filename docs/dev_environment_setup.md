# Development environment setup

How to set up the Tessera firmware development environment on a clean
machine: host tools, nRF Connect SDK toolchain, west workspace and a first
build for real hardware (`tessera/nrf52840`) and for the host
(`native_sim`).

| Item | Value |
|------|-------|
| SDK | nRF Connect SDK **v3.4.1** (pinned in `west.yml`) |
| Toolchain | NCS toolchain bundle for v3.4.1, managed by `nrfutil sdk-manager` |
| Workspace topology | west T2 (tessera-fw is the manifest repository) |
| Workspace root | any directory that contains tessera-fw as `firmware/` (see step 3) |
| SDK location | `<workspace>/deps/` (`path-prefix: deps`) |
| Reference host | Ubuntu 22.04 LTS, x86_64 |

> The toolchain version must match the SDK version pinned in `west.yml`.

> **Alternative:** the [development container](development_container.md) provides the same
> toolchain, plus the test tools (Renode, Robot Framework, pcscd, usbip, smpmgr), with only
> Docker installed on the host. CI uses it. Steps 1, 2 and 8 of this page are then not needed.

---

## 0. How the workspace is laid out

tessera-fw is the west manifest repository. A west workspace is a directory
that contains tessera-fw as `firmware/`. West creates `.west/` next to it
and checks out every project imported from the nRF Connect SDK under
`deps/`:

```
<workspace>/                <- west workspace root
├── .west/                  <- west config
├── deps/                   <- NCS + Zephyr + modules (~3.5 GB, generated)
│   ├── nrf/
│   ├── zephyr/
│   ├── nrfxlib/
│   ├── bootloader/mcuboot/
│   └── modules/...
└── firmware/               <- tessera-fw (manifest repo, Zephyr module)
    ├── west.yml
    ├── zephyr/module.yml
    ├── app/
    └── ...
```

The workspace root can be any directory. Step 3 describes the two supported
setups:

- **Standalone** (3a): a dedicated directory with only tessera-fw in it.
  This setup needs nothing beyond this repository.
- **Inside a parent repository** (3b): a repository that already contains
  tessera-fw as the `firmware/` submodule, so its root becomes the
  workspace.

Both setups produce the same layout and use the same commands from step 4
onwards.

---

## 1. Host prerequisites

### 1.1 System packages

```bash
sudo apt update
sudo apt install --no-install-recommends \
    git curl ca-certificates \
    gcc-multilib g++-multilib
```

- `git` is required to clone the repositories.
- `gcc-multilib` / `g++-multilib` are required by `native_sim`, which
  builds a 32-bit host executable by default. The NCS toolchain bundle does
  not include a host compiler.

CMake, Ninja, dtc, Python, west and the ARM cross-compiler all come from the
NCS toolchain bundle (step 2). Do not install them separately.

### 1.2 nrfutil

`nrfutil` is Nordic's command-line launcher. Install it:

```bash
mkdir -p ~/.local/bin
curl -fL -o ~/.local/bin/nrfutil \
    https://files.nordicsemi.com/artifactory/swtools/external/nrfutil/executables/x86_64-unknown-linux-gnu/nrfutil
chmod +x ~/.local/bin/nrfutil
```

Then update it and install the SDK manager command:

```bash
nrfutil self-upgrade
nrfutil install sdk-manager
nrfutil list                 # must show: sdk-manager
```

---

## 2. Install the NCS toolchain

Install only the **toolchain** with `sdk-manager`. West fetches the SDK
sources in step 4.

```bash
nrfutil sdk-manager toolchain install --ncs-version v3.4.1
nrfutil sdk-manager toolchain list          # v3.4.1 must be listed
```

The toolchain is installed under `~/ncs/toolchains/` by default (about 2 GB).
It contains the Zephyr SDK (ARM GCC), CMake, Ninja, dtc, Python with all NCS
Python requirements, and west.

### 2.1 Enter the toolchain environment

Every `west` command in this document must run **inside the toolchain
environment**. Open a shell with it:

```bash
nrfutil sdk-manager toolchain launch --ncs-version v3.4.1 --shell
```

Check it:

```bash
west --version
cmake --version
arm-zephyr-eabi-gcc --version
```

> Alternative: to load the environment into your current shell instead of
> opening a sub-shell, see
> `nrfutil sdk-manager toolchain env --help` (`--as-script` option).

---

## 3. Create the workspace

Choose **one** of the two setups. Both end with the shell at the
workspace root, ready for step 4.

### 3a. Standalone (default)

Use this setup if you only work on the firmware. Create an empty workspace
directory and clone tessera-fw into it as `firmware/`:

```bash
mkdir tessera-ws && cd tessera-ws
git clone https://github.com/AntonioMR/tessera-fw.git firmware
```

The directory name `tessera-ws` is only an example; any name works.

> Shortcut: west can clone the manifest repository and initialise the
> workspace in one command. Because `west.yml` declares
> `self: path: firmware`, the repository is cloned into `firmware/`:
>
> ```bash
> west init -m https://github.com/AntonioMR/tessera-fw tessera-ws
> cd tessera-ws
> ```
>
> If you use the shortcut, skip `west init -l firmware` in step 4 and go
> straight to `west update`.

### 3b. Inside a parent repository

Use this setup if tessera-fw is the `firmware/` submodule of another
repository, for example a project repository that also holds the hardware.
The root of that repository becomes the workspace, and must git-ignore
`.west/` and `deps/`.

```bash
git clone --recurse-submodules <parent-repository-url> <parent-directory>
cd <parent-directory>
```

---

## 4. Initialise the west workspace

Run from the **workspace root** (the directory that contains `firmware/`:
`tessera-ws/` or the parent repository), inside the toolchain shell:

```bash
west init -l firmware     # register firmware/ as the manifest repository
west update               # fetch NCS v3.4.1 + Zephyr + modules into deps/
west patch apply          # apply the patches of firmware/zephyr/patches.yml to deps/
west zephyr-export        # register the Zephyr CMake package
```

- `west init -l` (local) does not clone anything. It creates `.west/config`
  with `manifest.path = firmware`.
- `west update` downloads about 3.5 GB the first time and can take several
  minutes. To fetch only the pinned commits and reduce download size, use
  `west update --narrow -o=--depth=1`.
- `west patch apply` fixes faults of the pinned releases until a release
  carries the fix: each patch of `firmware/zephyr/patches.yml` says what it
  fixes. It applies them with `git apply`, so it fails on a tree that already
  has them. Before a `west update` to other revisions, and after a change of
  the patches, run `west patch clean` (it reverts every change and deletes the
  untracked files of the patched projects), then `west update` and
  `west patch apply` again.
- The manifest leaves out the SDK projects the badge never uses (the
  `name-blocklist` of `west.yml`). West does not delete the directory of a
  project that leaves the manifest: in an existing workspace, remove it from
  `deps/` by hand to recover the disk space.

Check the workspace:

```bash
west topdir               # -> the workspace root
west list nrf zephyr      # -> deps/nrf  v3.4.1 / deps/zephyr <pinned sha>
west config zephyr.base   # -> deps/zephyr
```

---

## 5. Build

Run the build commands from `firmware/` so build directories land in
`firmware/build/`, which tessera-fw git-ignores:

```bash
cd firmware
```

### 5.1 Tessera badge (product target)

```bash
west build -b tessera/nrf52840 -d build/tessera app
```

The board enables the full boot chain, so the build produces b0, MCUboot
(two copies, S0 and S1), the signed application and the b0 provisioning
data. Flash `build/tessera/merged_tessera_nrf52840.hex`, which holds all of
them. The images are signed with the development keys of `keys/dev/` (see
the `tessera/nrf52840` section in the [README](../README.md)).

The release build type adds `-- -DFILE_SUFFIX=release`. Some build warnings
are expected:

| Warning | Builds | Reason |
|---------|--------|--------|
| `enable CONFIG_DISABLE_FLASH_PATCH in production` | Debug (b0, MCUboot) | The Flash Patch and Breakpoint unit stays on while breakpoints are needed |
| `LOG_DEFAULT_LEVEL`, `LOG_MODE_MINIMAL`, `SECURE_BOOT_VALIDATION_LOG_LEVEL_INF` (b0), `MCUBOOT_LOG_LEVEL_INF`, `NCS_APPLICATION_BOOT_BANNER_STRING` (MCUboot) | Release (b0, MCUboot) | The NCS configurations of b0 and MCUboot set logging and banner options that have no effect once the release fragment turns logging off. A configuration fragment cannot clear them |
| `MCUBOOT_HW_DOWNGRADE_PREVENTION ... set more than once. Old value "y", new value "n"` | All (MCUboot: slot S1, and slot S0 when the build is configured again) | The sysbuild of the SDK sets the downgrade prevention of MCUboot to `n` on the nRF52840 with b0, whose hardware counters it does not support. The MCUboot fragments set it to `y` with the security counter of `lib/bootloader/security_counter/`, and the image keeps `y`: the warning reports the value of the sysbuild that is overridden. The build check `test_mcuboot_refuses_an_application_older_than_its_security_counter` confirms `y` in both slots |
| `BOOT_SIGNATURE_KEY_FILE ... set more than once` | All (MCUboot: slot S1, and slot S0 when the build is configured again) | Sysbuild sets the key of MCUboot to the private key that signs the application (`SB_CONFIG_BOOT_SIGNATURE_KEY_FILE`); the sysbuild extension of the module (`sysbuild/`) sets it after that to the list of verification keys (`SB_CONFIG_TESSERA_MCUBOOT_VERIFICATION_KEY_FILES`), and the image keeps the list. The build check `test_mcuboot_builds_in_the_signing_key_and_two_reserve_keys` confirms it in both slots |
| `Deprecated symbol USB_DEVICE_DRIVER`, `USB_DEVICE_STACK` | All (MCUboot) | The USB CDC ACM interface of serial recovery uses the previous USB device stack of Zephyr: MCUboot selects it on the nRF52840 |
| `USB_DEVICE_VID`, `USB_DEVICE_PID`, `USB_DEVICE_MANUFACTURER`, `USB_DEVICE_PRODUCT`, `USB_MAX_POWER` ... `got the value ''` | Serial recovery build of the Renode tests (MCUboot) | That build serves serial recovery on a UART instead of USB (`tests/system/boot/serial_recovery_uart.conf`): the USB settings of `app/sysbuild/mcuboot.conf` have no USB stack to apply to |

Sysbuild is enabled by default in NCS, so the build directory contains one
sub-directory per image (`build/tessera/app/zephyr/zephyr.elf`, …).

### 5.2 native_sim (host executable)

```bash
west build -b native_sim -d build/native_sim app
./build/native_sim/app/zephyr/zephyr.exe
```

The executable runs on the host and prints the hello-world banner. Stop it
with `Ctrl+C`.

### 5.3 Clean rebuild

Add `-p always` (pristine) to any `west build` command to rebuild from
scratch, or delete the build directory.

---

## 6. Install the commit hooks

The fast checks of the [coding standard](coding_standard.md) (formatting, checkpatch, ruff,
yamllint, hardware isolation, commit message) run as pre-commit hooks. Install them once per
clone, from `firmware/`:

```bash
pip install --user pre-commit     # already installed in the development container
pre-commit install                # installs the pre-commit and commit-msg hooks
```

The first commit afterwards takes a few minutes, while pre-commit downloads the pinned tools. To
run every hook on the whole repository: `pre-commit run --all-files`.

The slow checks that only CI runs (builds with warnings as errors, static analysis, API
documentation) are run locally with `scripts/run_static_checks.sh`, see the
[coding standard](coding_standard.md#51-running-the-ci-checks-locally). The API documentation
check runs in the [development container](development_container.md) only: it needs the Doxygen
version of the image, and other versions give other warnings.

---

## 7. Flash a board (optional)

The bootstrap does not need this step. It is only required to run the
firmware on hardware.

1. Install the SEGGER J-Link Software Pack (`.deb`) from
   <https://www.segger.com/downloads/jlink/>.
2. Install the Nordic udev rules so you can access the debug probe without
   root: <https://github.com/NordicSemiconductor/nrf-udev>.
3. Install the device command: `nrfutil install device`.
4. Flash:

   ```bash
   west flash -d build/tessera       # Tessera badge, J-Link on the J3 header
   ```

   `west flash` erases and writes only the pages of the merged image. The key revocation and the
   security counter of MCUboot (flash pages `0xFE000` and `0xFF000`) are not among them: a badge
   that has run a newer application refuses an older one, and a badge that has run an application
   signed with a reserve key refuses the keys before it. `west flash -d build/tessera --erase`
   erases the whole flash, both pages included. The security counter comes from the version in
   `app/VERSION`: builds of the same version are accepted in any order, and a unit that has run a
   higher version refuses the branches of a lower one
   ([versioning.md](versioning.md#8-development-units)).

---

## 8. Editor setup (optional)

`deps/` holds about 3.5 GB of sources. If you open the workspace root in
VS Code, exclude it from search and file watching in the workspace root's
`.vscode/settings.json`:

```json
{
  "search.exclude":   { "deps/**": true, "**/build/**": true },
  "files.watcherExclude": { "deps/**": true, "**/build/**": true }
}
```

The *nRF Connect for VS Code* extension detects the workspace automatically
once `.west/` exists. Select the v3.4.1 toolchain in it.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `west: unknown command "build"` | You are not inside a west workspace (run from the workspace root or below it), or `west init` was not run. |
| `FATAL ERROR: already initialized in ...` on `west init` | `.west/` already exists. Nothing to do; run `west update`. |
| `native_sim`: `cannot find -lgcc` / `bits/libc-header-start.h: No such file` | Missing 32-bit host libraries. Install `gcc-multilib g++-multilib` (1.1). |
| `west update` fails on a single project | Re-run `west update`. For a corrupted checkout, delete that directory under `deps/` and update again. |
| `failed to apply patch` on `west patch apply` | The patches are applied already, or the project has other changes. Run `west patch clean`, then `west patch apply` (step 4). |
