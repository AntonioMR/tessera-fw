# Continuous integration

One GitHub Actions workflow, `.github/workflows/ci.yml`, checks every change: the coding standard,
the builds and every virtual test level. This document describes its jobs, what they publish, how
to run each one locally and how to change the pipeline.

| Item | Value |
|------|-------|
| Workflow | `.github/workflows/ci.yml` |
| Runs on | every push to `master`, every pull request, and on demand (`workflow_dispatch`) |
| Environment | the [development container](development_container.md) image, in every job but `ci-result` |
| Result | the `ci-result` job: one check for the whole pipeline |

The image of the development container is built by its own workflow, `container.yml`
([development_container.md](development_container.md) §8).

---

## 1. Principles

- **Same commands as a developer.** Every job calls the script a developer runs locally
  (`scripts/run_static_checks.sh`, `scripts/run_renode_tests.sh`, the Python scripts of
  `scripts/`), in the same image. A CI failure is reproduced with the command of §2.
- **Same workspace layout.** Each job that needs the nRF Connect SDK checks this repository out
  to `firmware/`, fetches the west modules to `deps/` and applies the patches of
  `zephyr/patches.yml`, as in a local workspace. The cached modules may hold the patches of an
  earlier run: `west patch clean` reverts them first. `documentation` and `traceability` need this
  repository only.
- **The commit of the branch.** The jobs that build check out the head of a pull request, not the
  merge commit that GitHub creates, and set `TESSERA_BRANCH` to its branch (or to the branch of
  the push): the images carry a commit and a branch that exist ([versioning.md](versioning.md)).
- **CI only checks.** No job commits, formats or fixes anything.
- **One result.** `ci-result` fails when any job fails or is cancelled. It is the check to
  require for merging (§5).
- A new push to the same branch or pull request cancels the run in progress.

## 2. Jobs

| Job | What it does | Local command |
|-----|--------------|---------------|
| `commit-checks` | Every pre-commit hook on every file, checkpatch on the changes and gitlint on the commits of the pull request (or of the push) | `scripts/run_static_checks.sh pre-commit checkpatch gitlint` |
| `documentation` | API documentation of the product code with Doxygen: every file has a `@file` block, no Doxygen warning ([coding_standard.md](coding_standard.md) P11). Needs no west workspace | `scripts/run_static_checks.sh documentation` |
| `static-analysis` | CodeChecker on the product code, zero findings ([coding_standard.md](coding_standard.md) §5) | `scripts/run_static_checks.sh static-analysis` |
| `builds` | `tessera/nrf52840` debug and release (sysbuild), `native_sim`, warnings as errors; build checks of the release image; footprint report (§4) | `scripts/run_static_checks.sh builds` |
| `twister` | L1 and L2 Ztest suites and the USB/IP tests (L2) on `native_sim` with coverage, coverage per layer | see below |
| `renode` | L3 Robot Framework suites on the Renode platform: debug application without bootloaders, the signed boot chain (debug and release sysbuild builds, boot test images), the serial recovery build (debug sysbuild build whose MCUboot serves serial recovery on a UART, with its boot test images), and the test images that suites name in their metadata (Ztest suites built for the board) | `scripts/run_renode_tests.sh` |
| `traceability` | Host script tests, requirement tag validation, requirement → test matrix with the Twister, Renode and host test results | see below |
| `coverage-gate` | Coverage per layer against the latest green run on `master` (§3) | see below |
| `ci-result` | Result of the whole pipeline | — |
| `pages-site` | Runs on `master` only, a push or a manual run, after `documentation`: uploads the HTML of `api-documentation` as the site of GitHub Pages while the other jobs run. Deploying an artifact uploaded in the same job a moment before failed twice: the GitHub API lists a new artifact only after a delay | — |
| `pages` | Runs on `master` only, a push or a manual run, after a green `ci-result`: deploys the site of `pages-site` on GitHub Pages, <https://antoniomr.github.io/tessera-fw/> | — |

`traceability` waits for `twister` and `renode`, `coverage-gate` for `twister`, and `pages-site` for
`documentation`. The other jobs run in parallel. `traceability` runs even when the tests fail: the
matrix shows which requirements the failures affect.

The USB/IP tests (`tests/usbip/`) attach the USB device of `native_sim` to the kernel of the
runner, so the `twister` job runs its container privileged, with the host `/dev` and the kernel
modules of the runner (read-only), and loads `vhci-hcd` before Twister. In CI these tests fail,
instead of being skipped, when USB/IP is not available. If the hosted runners stop providing
`vhci-hcd`, the job moves to a self-hosted runner.

Twister, from the workspace root (details in [tests/README.md](../tests/README.md)):

```bash
west twister -T firmware/tests -T firmware/app -p native_sim \
  --coverage --coverage-tool gcovr --coverage-basedir firmware --outdir twister-out
python firmware/scripts/summarize_coverage.py summarize twister-out/coverage_summary.json \
  --output-dir twister-out/coverage-by-layer
```

Traceability, from `firmware/`, after Twister and the Renode suites:

```bash
python -m pytest tests/host --junit-xml=build/traceability/host-junit.xml
python scripts/generate_traceability_matrix.py --check
python scripts/generate_traceability_matrix.py \
  --twister-report ../twister-out/twister.json \
  --robot-output renode=build/renode-tests/robot_output.xml \
  --junit build/traceability/host-junit.xml \
  $(find ../twister-out -name report.xml -printf '--junit %p ') \
  --output-dir build/traceability
```

The other `--junit` options are the reports of the scenarios that Twister runs with its pytest
harness: the USB/IP tests and the button tests.

In the development container, the repository scripts run with `test-python` instead of `python`
([development_container.md](development_container.md) §6).

## 3. Coverage gate

During firmware development the coverage of a layer may not drop by more than
`max_drop_points` (0.5 points, `scripts/coverage_layers.yaml`) compared with `master`, in lines or
in branches. On every run, pull requests and pushes to `master` alike, `coverage-gate`:

1. Downloads the `coverage-report` artefact of the `twister` job of the same run.
2. Finds the latest successful run of `ci.yml` on `master` (a push) and downloads its
   `coverage-report` artefact: the baseline.
3. Runs `summarize_coverage.py compare` on the two `coverage_by_layer.json` files and writes the
   comparison to the job summary. A drop beyond the tolerance fails the job.

On a push to `master` the baseline is the previous green run, since the run in progress is not a
success yet. A drop is then already in `master`: the run fails, and the next pushes compare with
the same baseline until the coverage is back within the tolerance.

Without a successful run on `master` there is no baseline: the job warns and passes. The baseline
is only as old as the artefact retention of the repository (90 days by default), which every push
to `master` renews.

Locally, compare with a baseline downloaded from a run on `master`:

```bash
python firmware/scripts/summarize_coverage.py compare \
  baseline/coverage-by-layer/coverage_by_layer.json \
  twister-out/coverage-by-layer/coverage_by_layer.json
```

The absolute targets of each layer (`summarize --enforce-targets`) are not enforced yet.

## 4. Artefacts and reports

| Artefact | Job | Contents |
|----------|-----|----------|
| `firmware-images-development-keys` | `builds` | For the debug (`tessera/`) and release (`tessera-release/`) builds: `images/`, the images under their names ([versioning.md](versioning.md) §6: the merged image of the device, the application and MCUboot update images, the DFU packages and the provisioning data), the ELF files of every image, the signed application in Intel HEX, MCUboot signed for b0 (`signed_by_*`) and b0; `licenses/`, the licenses and notices of the code in the images (README.md, License) |
| `footprint-report` | `builds` | `footprint.md` and `.json`, ROM and RAM reports of the application (`<build>-app-rom.json`, `-ram.json`, `-rom-ram.txt`) |
| `api-documentation` | `documentation`, also on failure | HTML API documentation (`html/index.html`) and the Doxygen warnings (`warnings.log`) |
| `github-pages` | `pages-site` | The `html/` folder of `api-documentation`, as deployed on GitHub Pages by `pages` |
| `static-analysis-results` | `static-analysis`, on failure | CodeChecker results |
| `twister-report` | `twister` | `twister.json`, `twister.xml`, `twister.log`, the JUnit `report.xml` of the pytest scenarios (USB/IP tests) |
| `coverage-report` | `twister` | gcovr report, `coverage_summary.json`, coverage per layer |
| `renode-report` | `renode` | `robot_output.xml`, `log.html`, `report.html`, Renode logs |
| `traceability-matrix` | `traceability` | `traceability_matrix.md` and `.json` |

The images are signed with the development keys of `keys/dev/`: b0 verifies MCUboot with its
keys there, and MCUboot verifies the application with its own. They are for testing only, never
for a product.

Job summaries: `builds` shows the footprint, `twister` the coverage per layer, `traceability` the
matrix and `coverage-gate` the coverage comparison.

### 4.1 Footprint

`scripts/report_footprint.py` measures every image of the `tessera/nrf52840` builds (b0,
MCUboot, the application) against its partition. The partition is the `zephyr,code-partition` of
the devicetree of the image, so the report follows the real layout. It has one table per build,
read like a memory map: the image at the highest flash address first. Flash counts the MCUboot
header and the space reserved for the image trailer; RAM counts up to the end of the last
allocated section.

A usage of 90 % or more is a warning, shown as an annotation of the run. It does not fail the
pipeline: the linker and imgtool already fail a build that does not fit.

## 5. Required check

`ci-result` is the only check to require: a new job is added to its `needs` list, and the rule
does not change. A ruleset on `master` blocks force pushes and deletion. While the project has a
single maintainer, changes are pushed to `master` directly. When other people contribute, extend
the ruleset (Settings → Rules → Rulesets) with:

- require a pull request before merging
- require the status check `ci-result`, and branches up to date before merging

From then on, changes reach `master` through pull requests only, and `coverage-gate` stops a
coverage drop before it reaches `master`.

## 6. Caches

| Cache | Key | Saved |
|-------|-----|-------|
| West modules (`deps/`) | hash of `west.yml` | once per key, by the first job that misses it |
| pre-commit environments | hash of `.pre-commit-config.yaml` | once per key |
| ccache, one per job (`builds`, `twister`, `renode`) | job and commit | from pushes to `master` only; pull requests restore the latest one of `master` |

ccache is limited to 400 MB per job (`CCACHE_MAXSIZE`). Saving it only from `master` keeps the
caches of pull requests from filling the 10 GB cache storage of the repository. The static
analysis build does not use a cache.

## 7. Changing the pipeline

- **Image version:** the tag of the image is written in every job of `ci.yml`; the procedure is in
  [development_container.md](development_container.md) §8.
- **New job:** run it in the image, call a script that also runs locally, add it to the `needs`
  of `ci-result` and to the tables of §2 and §4.
- **New Robot suite:** a `.robot` file under `renode/tests/` or `tests/system/` is picked up by
  `run_renode_tests.sh` without changes to the workflow. A suite that sets up the badge with
  `Prepare The Badge With The Boot Chain` also gets the sysbuild builds and the MCUboot test
  images; one that sets it up with `Prepare The Badge For Serial Recovery`, the serial recovery
  build and its test images.
- **New Ztest suite:** picked up by Twister from `tests/` and `app/`.
- **New USB/IP test:** a `test_*.py` file in `tests/usbip/` runs in the
  `tessera.application.usbip` scenario without changes to the workflow; with the marker
  `error_state`, in `tessera.application.usbip.error` instead, and with the marker
  `usb_powered` (BOOT presses, USB power, paired and configured secure element), in
  `tessera.application.usbip.usb_powered`.
- **Check the workflow** before pushing, with actionlint (it also runs shellcheck on the steps):

  ```bash
  docker run --rm -v "$PWD:/repo:ro" -w /repo rhysd/actionlint:1.7.7 .github/workflows/ci.yml
  ```
