# Development container

The development image `ghcr.io/antoniomr/tessera-fw-dev` holds every tool needed to build and
test the firmware. CI runs in it (`.github/workflows/ci.yml`), and it can be used locally as a
VS Code dev container or from a terminal, so local and CI builds use the same toolchain.

The image holds the tools only. The nRF Connect SDK sources stay in the west workspace
(`deps/`), on the host, so the image does not change when `west.yml` changes.

The native setup without a container is described in
[dev_environment_setup.md](dev_environment_setup.md). Both setups use the same workspace layout
and the same commands.

| Item | Value |
|------|-------|
| Image | `ghcr.io/antoniomr/tessera-fw-dev:v3.4.1-8` |
| Tag scheme | `<NCS version>-<image revision>`, plus the short commit SHA |
| Base image | Official NCS toolchain image `ghcr.io/nrfconnect/sdk-nrf-toolchain:v3.4.1`, pinned by digest |
| Definition | `.devcontainer/Dockerfile`, `.devcontainer/devcontainer.json` |
| Published by | `.github/workflows/container.yml`, on `master` |

---

## 1. What the image contains

| Tool | Version | Use |
|------|---------|-----|
| NCS toolchain bundle | v3.4.1 | west, CMake, Ninja, dtc, Zephyr SDK (ARM GCC), Python with the NCS requirements, gcovr |
| Host gcc / g++ (multilib), make | Ubuntu 24.04 | `native_sim` builds |
| Renode | 1.17.0 | Virtual system tests (L3) |
| Robot Framework | 6.1 | System test suites, the version Renode requires |
| SEGGER J-Link | from the base image | Flashing and debugging |
| pcscd, libccid, pcsc-tools, pyscard | Ubuntu 24.04 / 2.3.1 | Host smart-card stack for the CCID tests over USB/IP. The `Info.plist` of libccid also lists the pid.codes test IDs of the badge, 1209:0001, which no libccid release lists yet |
| usbip | user-space tool | Attaching the `native_sim` USB device |
| iproute2, kmod | Ubuntu 24.04 | The TAP interface of the USB/IP tests; loading `vhci-hcd` in CI |
| smpmgr | 0.19.1 | MCUmgr SMP client for the management interface; the badge command groups are a plugin, `scripts/smpmgr/` |
| fido2-tools, python-fido2 | 1.14 / 2.2.1 | FIDO2 clients for the security key tests over USB/IP: the command-line tools of libfido2, and the Python client of `scripts/fido2_client.py` |
| pre-commit | 4.6.2 | Commit hooks of the coding standard |
| CodeChecker | 6.29.1 | Static analysis driver (Zephyr SCA variant `codechecker`) |
| clang, clang-tidy, cppcheck | Ubuntu 24.04 | Analyzers run by CodeChecker |
| Doxygen | 1.15.0 | API documentation, the version of the Zephyr documentation of NCS v3.4.1 |
| Graphviz | Ubuntu 24.04 | Diagrams of the API documentation, drawn by Doxygen with `dot` |
| imgtool | from the NCS sources (`deps/bootloader/mcuboot/scripts/`) | Image signing, used by the build and by the image upload tests (`tests/usbip/`) |

The Python packages of the repository scripts are pinned in `scripts/requirements-*.txt`, the
other test tools in `.devcontainer/requirements-image.txt` and the static analysis tools in
`.devcontainer/requirements-static-analysis.txt`.

---

## 2. Prerequisites

- Docker Engine, with your user in the `docker` group (`sudo usermod -aG docker $USER`, then log
  in again).
- git.
- About 14 GB of free disk: 7.5 GB for the image, 4 GB for `deps/`, the rest for builds.
- Optional: VS Code with the **Dev Containers** extension (`ms-vscode-remote.remote-containers`).

The NCS toolchain, nrfutil and the host packages of the native setup are **not** needed.

---

## 3. Get the image

### 3a. Pull the published image (default)

The image is private, like this repository. Log in to the GitHub container registry once with a
personal access token:

1. GitHub → **Settings** → **Developer settings** → **Personal access tokens** →
   **Tokens (classic)** → **Generate new token (classic)**.
2. Select only the scope **`read:packages`**, and generate the token.
3. Log in with it (Docker stores the credential):

   ```bash
   echo <token> | docker login ghcr.io -u <github-user> --password-stdin
   ```

Then pull the image:

```bash
docker pull ghcr.io/antoniomr/tessera-fw-dev:v3.4.1-8
```

### 3b. Build the image locally

Needed when changing the image (§8), or without registry access. From the repository root:

```bash
docker build -f .devcontainer/Dockerfile -t ghcr.io/antoniomr/tessera-fw-dev:local .
```

The first build takes 10 – 30 minutes, most of it downloading the base image. A local build is
not identical to the published one: the Ubuntu packages may have changed in between.

To use a local build in the dev container, either tag it with the version the configuration
expects (`docker tag ghcr.io/antoniomr/tessera-fw-dev:local ghcr.io/antoniomr/tessera-fw-dev:v3.4.1-8`),
or switch `devcontainer.json` from `"image"` to the commented `"build"` entry.

---

## 4. Create the workspace

Clone the repository as in [step 3 of the native setup](dev_environment_setup.md#3-create-the-workspace)
(standalone or inside the Tessera project repository). Then, the first time only, initialise the
workspace from inside the container (§5), at the workspace root:

```bash
west init -l firmware
west update
west patch apply
```

`west patch apply` applies the patches of `firmware/zephyr/patches.yml` to `deps/`
([dev_environment_setup.md](dev_environment_setup.md) step 4). `.west/` and `deps/` are created on
the host, in the workspace root, so they survive the
container and are shared with a native setup.

---

## 5. Use the container

### 5.1 VS Code

1. Open the **repository folder** (`firmware/`), not the workspace root.
2. Run **Dev Containers: Reopen in Container**.

The dev container mounts the whole workspace root at `/workdir` and opens `/workdir/firmware`.
You work as the user `developer`, whose UID matches yours, so files created in the container
belong to you. Every terminal has the toolchain environment loaded.

### 5.2 Terminal

From the workspace root:

```bash
docker run --rm -it --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$PWD":/workdir -w /workdir ghcr.io/antoniomr/tessera-fw-dev:v3.4.1-8
```

Inside the container, build and test with the commands of
[step 5 of the native setup](dev_environment_setup.md#5-build) and of
[tests/README.md](../tests/README.md), without the `nrfutil sdk-manager toolchain launch`
prefix.

---

## 6. Python environments

The image has three Python environments. Do not install packages into any of them.

| Environment | Contains | Used by |
|-------------|----------|---------|
| Toolchain Python (on the `PATH` as `python3`) | NCS and Zephyr requirements, gcovr | west, Twister, the CMake build |
| Test tools, `/opt/venvs/test` | Robot Framework, Renode test requirements, `scripts/requirements-*.txt`, pyscard, smpmgr, python-fido2, pre-commit | The repository scripts, the system tests and the commit hooks |
| Static analysis, `/opt/venvs/static-analysis` | CodeChecker (`.devcontainer/requirements-static-analysis.txt`) | The static analysis of the firmware build |

The toolchain Python is left exactly as NCS ships it: Renode and smpmgr pin versions that
conflict with its packages. The other two environments are not on the `PATH`, because CMake
would then use their `python3` for the build. They are reached through these commands:

| Command | Runs |
|---------|------|
| `test-python` | The test tools interpreter: `test-python scripts/generate_traceability_matrix.py --check`, `test-python -m pytest tests/host` |
| `robot` | Robot Framework |
| `renode-test` | Renode's Robot Framework launcher, with the test tools environment |
| `smpmgr` | MCUmgr SMP client |
| `pre-commit` | The commit hooks (`pre-commit run --all-files`) |
| `CodeChecker` | CodeChecker, found on the `PATH` by the Zephyr static analysis integration |
| `doxygen` | Doxygen, from `/opt/doxygen` |
| `without-toolchain-environment` | Runs a command with the system tools first on the `PATH` and without the toolchain variables (`LD_LIBRARY_PATH`, `PERL5LIB`, `GIT_EXEC_PATH`…), which break the system Python, Perl and git, and make Graphviz load the toolchain libraries. `pre-commit`, `CodeChecker` and `doxygen` run through it |

---

## 7. USB devices

The container has no access to USB devices by default. Uncomment `runArgs` in
`devcontainer.json` (or add the same options to `docker run`) to:

- **Flash with a J-Link probe.** The host also needs the SEGGER udev rules, or the probe is only
  accessible to root.
- **Attach the `native_sim` USB device over USB/IP** (the tests of `tests/usbip/`,
  [tests/README.md](../tests/README.md)). The host must load the virtual host controller first:
  `sudo modprobe vhci-hcd`. The attached device belongs to the host kernel: the device nodes that
  its drivers create (`/dev/ttyACM*` today, `hidraw` and `input` nodes later) appear after the
  container has started, so only a mount of the whole host `/dev` shows them. The TAP interface
  of the firmware network needs `--privileged` too.

```json
"runArgs": ["--privileged", "--volume=/dev:/dev"]
```

`--privileged` gives the container full access to the host devices. Enable it only when needed.
For the J-Link probe alone, `--volume=/dev/bus/usb:/dev/bus/usb` is enough.

---

## 8. Changing the image

Every change to a file that goes into the image produces a new image version: the
`.devcontainer/Dockerfile`, its `.dockerignore`, `.devcontainer/requirements-*.txt` and
`scripts/requirements-*.txt`. Changes to `devcontainer.json`, to the smoke test or to
`container.yml` do not; test the last two with a manual run of `container.yml`
(**Actions** → **Container** → **Run workflow**), which builds and tests the image without
publishing it.

1. Make the change and bump `IMAGE_REVISION` in `.devcontainer/Dockerfile`.
2. Build and test locally (§3b), then run the smoke test inside the container, from the workspace
   root:

   ```bash
   firmware/.devcontainer/smoke_test.sh
   ```

   It checks the tools, builds `tessera/nrf52840` and `native_sim`, runs the Ztest suites and
   the host script tests.
3. Open a pull request. `container.yml` builds the image and runs the smoke test. It fails if the
   version tag already exists in the registry, that is, if `IMAGE_REVISION` was not bumped.
4. Merge. `container.yml` publishes the new version on `master`.
5. In a second commit, update the tag in `.github/workflows/ci.yml` (every job), in
   `.devcontainer/devcontainer.json`, and in the examples of this document. It must come after the publication: CI pulls the image from the
   registry.

To update the nRF Connect SDK: change the base image tag and digest, set `NCS_VERSION` and reset
`IMAGE_REVISION` to 1 in the Dockerfile, together with the revision in `west.yml`.

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---------|-------------|
| `denied` or `unauthorized` on `docker pull` | Not logged in to `ghcr.io`, or the token lacks `read:packages` (§3a). |
| `ModuleNotFoundError` when running a repository script | The script ran with `python3` (toolchain). Use `test-python` (§6). |
| Files in the workspace owned by root | The container ran as root. Use `--user "$(id -u):$(id -g)"` (§5.2) or the dev container. |
| `west: unknown command "build"` | The workspace is not initialised, or the container was started outside the workspace root (§4). |
| No USB device inside the container | `runArgs` not enabled (§7). |
| USB/IP tests skipped: `vhci-hcd is not loaded` or `no TAP interface` | `vhci-hcd` not loaded on the host, or the container is not privileged (§7). |
