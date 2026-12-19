# Coding standard

This document defines the rules that Tessera firmware code follows, how each rule is enforced, and
the deviations from them. It applies from the first line of code: a rule is not retrofitted later.

| Item | Value |
|------|-------|
| Base standard | Zephyr Coding Guidelines (MISRA C:2012 subset) and Zephyr code style |
| Reference version | The Zephyr tree of the pinned NCS release (`ncs-v3.4.1`), `doc/contribute/` |
| Project rules | §3 |
| Configuration files | `.clang-format`, `.editorconfig`, `.checkpatch.conf`, `.ruff.toml`, `.yamllint`, `.gitlint`, `.pre-commit-config.yaml` |
| Deviations | §6 |

---

## 1. Scope

| Code | Rules that apply |
|------|------------------|
| Product code: `app/`, `lib/`, `drivers/`, `boards/`, `include/` | All rules |
| Test code: `tests/` (Ztest suites, shared mocks) | Style, formatting and the project rules except P3 and P11. Static analysis and the P3 check are not applied: Ztest and FFF macros break the guidelines by design, and test code does not ship |
| Python: `scripts/`, `tests/host/`, `renode/` | Python style (§4.3) |
| C#: the Renode peripheral models, `renode/models/*/*.cs` | C# style (§4.5) |
| Configuration: Kconfig, devicetree, CMake, YAML | Zephyr style for each language (§4.4) |
| Third-party code: everything under `deps/` (Zephyr, NCS, MCUboot, modules) | None. It keeps its own rules and is excluded from every check |

## 2. Base rules

### 2.1 Zephyr Coding Guidelines

Every rule of the Zephyr Coding Guidelines is required:

- **Main rules:** the MISRA C:2012 subset adopted by Zephyr (16 directives and 131 rules). The list,
  with the MISRA and CERT C references of each rule, is in `doc/contribute/coding_guidelines/` of
  the reference version. Rules worth noting for this project:
  - Rule 17.2: no recursion, direct or indirect.
  - Rule 21.2: no reserved identifiers, so no leading underscore in our names (§3.2).
  - Rule 21.3: no `malloc()`/`free()` (extended by P3).

  Every rule is required, but not every rule is checked by a tool: §5.2 lists the rules checked by
  static analysis and the ones left to review.
- **Additional rules:**
  - A.1: no conditional compilation of function or structure declarations in headers. Use
    `IS_ENABLED()` in code.
  - A.2: inclusive language, in code, comments, documentation and branch names.
  - A.3: common macro names (`MIN`, `MAX`, `ARRAY_SIZE`) are not redefined or wrapped.
  - A.5: C library use limited to C11 (no Annex K) plus `gmtime_r()`, `strnlen()` and
    `strtok_r()`. A.4 (kernel only) does not apply.

### 2.2 Zephyr style and API guidelines

- **Code style:** Zephyr C style (Linux kernel style with Zephyr's changes), 100-column lines, tabs
  for indentation, braces on every `if`/`else`/loop body. Formatting is defined by `.clang-format`
  (§4.1).
- **Naming:** Zephyr naming conventions, plus the module prefix of §3.2.
- **APIs and drivers:** Zephyr device driver model, devicetree and Kconfig for configuration, and
  Zephyr API conventions (negative `errno` return codes, `const struct device *` first).

## 3. Project rules

Project rules add to the base rules. Each one has an identifier (P*n*) used by the enforcement table
(§5) and by deviations (§6).

### 3.1 P1 — Descriptive names

Identifiers are spelled out, without ad-hoc abbreviations: `power_state_channel`, not `pwr_chan`;
`request`, not `req`. Established acronyms are kept (USB, BLE, NFC, LED, APDU, GPIO, I2C, UICR).
This applies to every identifier, including local variables, struct members and file names.

### 3.2 P2 — Module prefix

Every identifier at file scope starts with the root of the module that owns it, so that a symbol
seen in a backtrace, a fault record, the map file or a static-analysis report identifies where it
comes from.

- **Applies to:** functions (public and `static`), types (`struct`, `enum`, `union`, `typedef`),
  macros, enum constants, and variables at file scope (global and `static`).
- **Does not apply to:** local variables, function parameters and struct members.
- **Root:** the module, class or file name, in lowercase for functions, types and variables
  (`version_hardware_revision_read()`), in uppercase for macros and enum constants
  (`VERSION_HARDWARE_REVISION_MAX`).
- **Same prefix for public and private symbols.** Visibility is given by `static` and by where the
  declaration lives, not by the name. No `prv_`, `s_` or leading-underscore variants (leading
  underscores are reserved identifiers, Rule 21.2).
- **Module-internal symbols** shared between files of one module keep the prefix and are declared in
  a private header inside the module directory, never under `include/`.
- **Test doubles** take the prefix `fake_` followed by the API they replace (`fake_gpio_reset()`).
- **Exceptions:** names imposed by C or Zephyr: `main()`, `DT_DRV_COMPAT`, and the symbols that
  Zephyr macros generate (`LOG_MODULE_REGISTER()`, `DEVICE_DT_DEFINE()`…). The cryptographic
  interface of the crypto service (`<tessera/crypto_interface.h>`) has the form of PSA Crypto: its
  functions and macros take the prefix `tessera_crypto_` (`TESSERA_CRYPTO_`) in place of `psa_`.
- **Abbreviated roots:** a long root may be abbreviated only when agreed and listed below.

| Module | Approved prefix |
|--------|-----------------|
| — | — |

### 3.3 P3 — No dynamic allocation

Product code does not allocate memory at run time: no C library allocator (`malloc()`, `calloc()`,
`realloc()`, `free()`, Rule 21.3), and no Zephyr heap (`k_malloc()`, `k_calloc()`, `k_free()`,
`k_heap_*()`, `sys_heap_*()`). Memory is defined statically (`K_THREAD_STACK_DEFINE`,
`K_MEM_SLAB_DEFINE`, static buffers). Zephyr subsystems that allocate internally from pools sized by
Kconfig (zbus, net_buf) are allowed. Checked by `scripts/check_dynamic_allocation.py`.

### 3.4 P4 — No recursion

Rule 17.2 of §2.1, recorded as a project rule because the stack sizing method depends on it: every
call graph is acyclic, so the worst-case stack usage of each thread can be computed.

### 3.5 P5 — Hardware isolation (H1)

`nrfx`, `hal/nrf_*`, `<nrf…>` and NCS-exclusive headers are included only under `drivers/` and
`boards/`. Every other module reaches the hardware through Zephyr APIs, so the same source builds
for `native_sim`.

### 3.6 P6 — Warning-free build

Every build compiles with warnings as errors: `CONFIG_COMPILER_WARNINGS_AS_ERRORS=y` in
`app/prj.conf`, and Twister enables it by default for the test suites. Project code also compiles
with these extra warnings: `-Wextra -Wshadow -Wformat=2 -Wpointer-arith -Wvla -Wdouble-promotion
-Wold-style-definition -Wmissing-prototypes`.

- The extra warnings are set in the module `CMakeLists.txt` on every library target of this
  repository and on the application or test suite, so a new library gets them without opting in.
  The sysbuild images (MCUboot, b0) and third-party code keep their own warning set. A library
  target built here from third-party sources, such as STSELib
  (`drivers/crypto/stsafe_a120/stselib/`), sets the target property `TESSERA_THIRD_PARTY` and is
  left out.
- They also apply to the Zephyr, CMSIS and nrfx headers that our code includes, which rules out
  `-Wundef` (those headers test undefined `CONFIG_` symbols), `-Wcast-align` (`CONTAINER_OF()`)
  and `-Wstrict-prototypes` (`cbprintf_cb`). `-Wold-style-definition` covers our own definitions
  instead of `-Wstrict-prototypes`.
- `-Wconversion` is not used: it is too noisy with Zephyr macros.
- Unused parameters (`-Wextra`), common in driver API callbacks, are marked with `ARG_UNUSED()`.

### 3.7 P7 — Commit messages

Commit messages follow Conventional Commits:

```
<type>(<scope>): <subject>

<body>
```

- **Type:** `feat`, `fix`, `docs`, `test`, `ci`, `build`, `refactor`, `perf`, `style`, `chore`,
  `revert`.
- **Scope:** optional, the area changed (`board`, `renode`, `tests`, a module name).
- **Subject:** imperative, lowercase start, no final period, title line at most 72 characters.
- **Body:** explains why. An optional introductory paragraph of at most 3 lines, followed by a list
  of bullets of at most 2 lines each. Free text may follow the bullets (issue references, build
  instructions, notes) without a length limit. Lines at most 100 characters. URLs and trailers
  (`Co-Authored-By:`) are exempt from the line length.

### 3.8 P8 — zbus channels (Z1, Z2)

Modules exchange notifications on zbus channels, following the architecture rules Z1 and Z2:

- **One publisher per channel (Z1).** The owning module defines the channel with
  `ZBUS_CHAN_DEFINE()` in one of its `.c` files and declares it in its public header with
  `ZBUS_CHAN_DECLARE()`. Only that module calls `zbus_chan_pub()`, `zbus_chan_notify()` or
  `zbus_chan_claim()` on it. The owning module is `app/`, `lib/<layer>/<module>/` or
  `drivers/<class>/<driver>/`. Tests may publish on any channel to inject messages.
- **Small, self-contained messages (Z2).** The message is a struct without pointer members, also in
  its nested structs. Next to the channel definition,
  `BUILD_ASSERT(sizeof(struct <message>) <= CONFIG_ZBUS_MSG_SUBSCRIBER_NET_BUF_STATIC_DATA_SIZE)`
  checks that it fits a zbus message buffer: 32 bytes, set by the module runtime.
- **Names.** `<module>_state_channel` with `struct <module>_state_message` for a state, and
  `<module>_event_channel` with `struct <module>_event_message` for events. A channel named after
  its content keeps the same pattern (`management_request_channel`).

Checked by `scripts/check_zbus_channels.py`. A publication through a pointer to a channel cannot be
attributed by the check and is not allowed.

### 3.9 P9 — License header

Every file starts with its license, as an SPDX identifier in its first lines. Files of this
project carry the copyright notice, with the year the file was created, and Apache-2.0:

```c
/*
 * Copyright (c) 2026 Antonio Morales
 *
 * SPDX-License-Identifier: Apache-2.0
 */
```

- The same lines in the comment syntax of each file (`#` or `//`), after a shebang if there is
  one.
- The description of the file follows the license: in C files, in the `@file` block of P11; in
  the other files, in the same comment, after an empty comment line.
- The year is not updated when the file changes, and the header has no date or file version:
  the history of a file is in git, and versions belong to the firmware image.
- Copies of third-party files keep their own copyright and license.
- Not required: documentation (`*.md`), `LICENSE`, empty placeholders (`.gitkeep`), key files
  (`*.pem`, which some parsers reject with text before the key) and test fixtures.

The license text is in `LICENSE`. Checked by `scripts/check_license_header.py`.

### 3.10 P10 — Cryptographic interface

The modules above the crypto service reach cryptography through its interface only
(`<tessera/crypto_interface.h>`), so that they depend neither on the cryptographic library of the
build nor on the secure element. In `app/` and `lib/`, outside `lib/services/crypto/`:

- No call of a PSA Crypto function. PSA types, constants and macros are allowed, and so are the
  accessors of `psa_key_attributes_t` (`psa_set_key_*()`, `psa_get_key_*()` except
  `psa_get_key_attributes()`, `psa_key_attributes_init()`, `psa_reset_key_attributes()`), which
  the interface keeps.
- No call of Mbed TLS, of the STSAFE-A120 driver or of STSELib, and no include of their headers.

The drivers are not concerned: the platform layer of STSELib uses PSA for the host session. The
Bluetooth and USB stacks of Zephyr use PSA inside their own code. Checked by
`scripts/check_crypto_interface.py`.

### 3.11 P11 — API documentation

Product code (§1) is documented with Doxygen comments, from which `docs/doxygen/Doxyfile`
generates an HTML reference of every module. Every C file is documented, and so is every symbol
in it, the `static` ones too.

- **File.** After the license header (P9), a `@file` block gives the group of the file and its
  description: a one-sentence brief, followed by more paragraphs if needed. Doxygen skips a file
  without `@file`, and everything in it.

  ```c
  /*
   * Copyright (c) 2026 Antonio Morales
   *
   * SPDX-License-Identifier: Apache-2.0
   */

  /**
   * @file
   * @ingroup power
   * @brief Power service: power source and charger status, published on power_state_channel.
   */
  ```

- **Module.** Each module is a group named after its root (P2), defined with `@defgroup` in its
  main public header, with the description of the module. The group belongs to the group of its
  layer (`@ingroup`, one of the layers of `docs/doxygen/groups.dox`), and `@{ … @}` encloses the
  declarations of the header. The other headers and the sources of the module join the group
  with `@ingroup` in their `@file` block. A part with its own interface (the cryptographic
  interface of the crypto service, the emulator of a driver) is a group inside the group of its
  module.
- **Symbols.** Every function, macro, type, enumerator, struct or union member and file-scope
  variable has a documentation comment: `/** … */` before it, or `/**< … */` after a member, an
  enumerator or a macro, on the same line. This includes the objects that macros define at file
  scope: zbus channels, modules and listeners of the module runtime, driver APIs
  (`DEVICE_API()`), USB descriptors and `DT_DRV_COMPAT`.
- **Functions and function-like macros.** A brief, `@param` for every parameter, and `@return` or
  `@retval` for a result.
- **Declaration and definition.** A function or zbus channel declared in a header and defined in
  a source file has the same comment in both, word for word. Doxygen merges two identical
  comments, but reports a difference only in `@param` and `@retval`, so
  `scripts/check_definition_comments.py` compares the whole comments. Notes about
  the implementation alone go at the end of the comment of the definition, between `@internal`
  and `@endinternal`: they stay in the source and are left out of the generated documentation.
- **Driver APIs.** The structure of a driver API (`__subsystem struct <class>_driver_api`) and its
  function pointer types stay between `@cond INTERNAL_HIDDEN` and `@endcond`, as in Zephyr. The
  functions of the driver header are the interface.
- **Deviations.** The suppression comment of a deviation (§6.1) stays a plain comment, between the
  documentation comment and the code it applies to.
- **File-scope macros.** Doxygen does not read Zephyr headers. It expands the macros used at file
  scope with the definitions of `PREDEFINED` in `docs/doxygen/Doxyfile`, which remove them or
  replace them with the object they create. A new macro of this kind needs its entry there.

Checked by the documentation check of `scripts/run_static_checks.sh` (§5.1): a file without
`@file` and any Doxygen warning fail it. The comments of declarations and definitions are checked
by `scripts/check_definition_comments.py`.

## 4. Formatting and files

### 4.1 C code

- `.clang-format` is a copy of Zephyr's, kept in this repository so that changes on an NCS upgrade
  are deliberate.
- clang-format is pinned to the version of the development container (21.1.8). Other versions
  format differently, so the pre-commit hook installs the pinned version on the host.
- checkpatch runs with `.checkpatch.conf`, a copy of Zephyr's. checkpatch.pl itself is taken from
  the Zephyr tree of the workspace. It checks only the changed lines, like Zephyr's CI.

### 4.2 Editor settings

`.editorconfig`, a copy of Zephyr's: tabs for C, Kconfig and devicetree, spaces for CMake, Python
and YAML, UTF-8, LF line endings, final newline, no trailing whitespace, 100-column lines. It adds
4 spaces for C# (§4.5).

### 4.3 Python

Python code is formatted and linted with ruff (`.ruff.toml`), with the rule selection and settings of
Zephyr's Python style. The Renode scripts and models (`renode/`) are excluded: they run in Renode's
IronPython 2.7 engine, with globals injected by Renode, so ruff can neither parse nor check them.

### 4.4 Kconfig, devicetree, CMake and YAML

Zephyr style for each language (`doc/contribute/style/` of the reference version). YAML files are
checked with yamllint, using a copy of Zephyr's `.yamllint`.

### 4.5 C#

The Renode peripheral models that need a bus interface or precise virtual time are written in C#
(`renode/models/<model>/<Model>.cs`). Renode compiles them when a script includes them
(`renode/tessera_platform.resc`); they extend Renode's framework, so they follow the style of
Renode's own models:

- 4-space indentation, braces on their own line, 100-column lines.
- `PascalCase` for types, methods, properties and constants, `camelCase` for fields and local
  variables, interfaces prefixed with `I`.
- Registers listed in a private `Registers` enum, named in words (`TransmitPointer`, not
  `TXD_PTR`) with their offsets as values, and defined with the register framework; the field
  names keep the names of the datasheet.
- Namespace `Antmicro.Renode.Peripherals.<class>` (for example `I2C`): a platform description
  finds peripheral types in that namespace only.
- A comment before each type and each method says what it does; the file starts with the license
  (P9) and a description of the model.
- Each model has a `README.md` next to it that states what it models, its sources, its timing and
  its deviations from the device.

No formatter or analyser runs on C#: the container has the Renode runtime, not a .NET SDK. A
compile error shows when Renode first includes the file, so the platform self-test
(`renode/tests/tessera_platform.robot`) is run after a change. checkpatch checks the files as text
(spelling, line length).

## 5. Enforcement

| Check | Rules | Pre-commit | CI |
|-------|-------|------------|----|
| Whitespace, final newline, LF line endings, merge markers, large files | §4.2 | Yes | Yes |
| clang-format | §2.2, §4.1 | Yes | Yes |
| checkpatch (`scripts/checkpatch.sh`, changed lines only) | §2.2 | Yes (staged changes) | Yes (changes of the pull request) |
| H1 include check (`scripts/check_hardware_isolation.py`) | P5 | Yes | Yes |
| Dynamic allocation check (`scripts/check_dynamic_allocation.py`) | P3, Rule 21.3 | Yes | Yes |
| zbus channel check (`scripts/check_zbus_channels.py`) | P8 | Yes | Yes |
| License header check (`scripts/check_license_header.py`) | P9 | Yes | Yes |
| Cryptographic interface check (`scripts/check_crypto_interface.py`) | P10 | Yes | Yes |
| Declaration and definition comments (`scripts/check_definition_comments.py`) | P11 | Yes | Yes |
| API documentation: `@file` blocks and Doxygen with warnings as errors | P11 | — | Yes |
| ruff, yamllint | §4.3, §4.4 | Yes | Yes |
| gitlint (`.gitlint`, body structure rule in `scripts/gitlint/`) | P7 | Yes (commit message) | Yes (commits of the pull request) |
| Compiler warnings | P6 | — | Every build |
| Static analysis: CodeChecker with Clang Static Analyzer and clang-tidy | §2.1 (§5.2), P4 | — | Yes |

P1 and P2 are checked in review.

**Static analysis** runs CodeChecker directly on the `compile_commands.json` of a dedicated build:

- **Build:** `tessera/nrf52840` application image, without sysbuild, with every library and driver
  enabled by `scripts/static_analysis/all_modules.conf`, so that all product code is analyzed
  before the application uses it.
- **Files:** product code only (§1), selected by `scripts/static_analysis/codechecker_skipfile.txt`
  for both the analysis and the reports. Reports in Zephyr, nrfx or CMSIS headers are dropped.
- **Checkers:** `scripts/static_analysis/codechecker.yaml`: CodeChecker's default profile plus the
  clang-tidy checks of §5.2.
- **Policy:** zero findings, with no baseline. A finding is fixed or recorded as a deviation (§6).
- **Not used:** cppcheck and its MISRA addon. The cppcheck preprocessor cannot expand the nrfx
  headers that every target file includes, so it analyzes nothing on the target build. Zephyr's own
  CodeChecker integration (`ZEPHYR_SCA_VARIANT`) is not used either: it ignores a failed analysis
  and reports the results of the previous run.

### 5.1 Running the CI checks locally

The checks that pre-commit leaves to CI (builds with warnings, static analysis, API documentation,
gitlint over every commit of the branch) are slow, so they do not run on every commit. One script
runs all of them locally, with the same commands as CI, which calls the same script:

```bash
scripts/run_static_checks.sh            # every check
scripts/run_static_checks.sh --help     # list of checks, to run a single one
```

It runs from the repository root, in the development container, which has every tool installed.
Running it before opening a pull request means the static-checks workflow will not fail.

| Check | What it does |
|-------|--------------|
| `pre-commit` | Every pre-commit hook on every file |
| `checkpatch` | checkpatch on the changes of the branch (`--base`, default `origin/master`) |
| `gitlint` | Commit messages of the branch |
| `documentation` | Every product file has a `@file` block, and Doxygen generates the API documentation without a warning (P11). Output in `build/static-checks/documentation/`: `html/index.html` and `warnings.log`. It needs no west workspace, but runs in the development container only: other Doxygen versions warn differently |
| `static-analysis` | Static analysis build and CodeChecker (§5) |
| `builds` | `tessera/nrf52840` (sysbuild) and `native_sim` builds, the `tessera/nrf52840` release image with its build checks (`tests/build/`), and the footprint report of the `tessera/nrf52840` images (`build/static-checks/footprint/`) |

Builds and analysis run as many parallel jobs as there are CPUs; `--jobs` sets another number.

In CI, `.github/workflows/ci.yml` runs the script in four jobs, on every push to `master` and
every pull request: `commit-checks` (`pre-commit`, `checkpatch` and `gitlint` on the commits of
the pull request), `documentation`, `static-analysis` and `builds`. A failed analysis uploads the
CodeChecker results as an artefact; `documentation` always uploads the API documentation.

### 5.2 Coverage of the Zephyr Coding Guidelines

Static analysis and the compiler check the guidelines below. When the configuration was set up,
the main checks (recursion, reserved identifiers, braces, `switch`, assignment in conditions,
macros, literal suffixes, `atoi()`, `rand()`, `#if 0`, null dereference, dead stores) were verified
against a file with one violation of each.

| Guideline (MISRA C:2012 number) | Checked by |
|---------------------------------|------------|
| Dir 4.1, Rule 1.3, 2.2, 9.1: run-time failures, undefined behaviour, dead stores, uninitialized values | Clang Static Analyzer (null dereference, division by zero, dead stores…) |
| Dir 4.4: code disabled with `#if 0` | `readability-avoid-unconditional-preprocessor-if` |
| Dir 4.7, Rule 17.7: return values used | `bugprone-unused-return-value`, `cert-err33-c` (C library functions); Zephyr API return values in review |
| Rule 2.7: unused parameters | `-Wextra` (P6) |
| Rule 5.3: no shadowing | `-Wshadow` (P6) |
| Rule 7.3: uppercase literal suffix | `readability-uppercase-literal-suffix` |
| Rule 8.2, 8.4: prototypes | `-Wold-style-definition`, `-Wmissing-prototypes` (P6) |
| Rule 8.5: one declaration | `readability-redundant-declaration` |
| Rule 13.4: result of an assignment not used | `bugprone-assignment-in-if-condition` |
| Rule 15.6: braces on every body | `readability-braces-around-statements`, checkpatch |
| Rule 16.3: no implicit fallthrough | `-Wimplicit-fallthrough`, part of `-Wextra` (P6) |
| Rule 16.4, 16.6: `default` label, at least two clauses | `bugprone-switch-missing-default-case`, `hicpp-multiway-paths-covered` |
| Rule 17.2: no recursion (P4) | `misc-no-recursion` |
| Rule 18.8: no variable-length arrays | `-Wvla` (P6). The Zephyr logging macros, expanded in our code, use fixed-size buffers with `CONFIG_LOG_USE_VLA=n` (`app/debug.conf`) |
| Rule 20.7: macro parameters in parentheses | `bugprone-macro-parentheses` |
| Rule 21.1, 21.2: no reserved identifiers | `bugprone-reserved-identifier`, `clang-diagnostic-reserved-identifier` |
| Rule 21.3: no dynamic allocation (P3) | `scripts/check_dynamic_allocation.py` |
| Rule 21.7: no `atoi()`, `atol()` | `cert-err34-c` |
| Rule 21.17, 21.18: unsafe string functions | `bugprone-unsafe-functions` |

Also enabled, beyond the guidelines: `readability-misleading-indentation`,
`readability-duplicate-include`, `cert-msc30-c` and `cert-msc32-c` (no `rand()` in a security
device).

**Checked in review:** the other rules, mainly the essential type model (Rules 10.1–10.8),
conversions and casts (11.x), expressions (12.x), the preprocessor rules not listed above (20.x) and
the remaining directives. Their checks are left out because they are too noisy with Zephyr macros,
as `-Wconversion` is: `readability-implicit-bool-conversion` (Rule 14.4) would flag
`if (IS_ENABLED(CONFIG_…))`, which Zephyr recommends, and `bugprone-narrowing-conversions` or
`hicpp-signed-bitwise` (10.x) would flag most register and flag manipulation.

## 6. Deviations

A deviation is a documented, justified exception to a rule. A rule is not broken without one.

### 6.1 Process

1. The deviation is added to the table below in the same pull request that needs it.
2. The suppression is local to the affected code, with a comment that gives the deviation
   identifier:
   - Static analysis: `/* codechecker_suppress [checker] D-n: reason */` on the line above.
   - Compiler warnings: `#pragma GCC diagnostic` push/ignored/pop around the code, with the
     identifier in a comment.
3. A deviation that applies to a whole rule (for example, a construct that every Zephyr macro
   expands to) is suppressed in the tool configuration instead, and the table states it.

### 6.2 Deviation list

| ID | Rule | Scope | Justification | Suppression |
|----|------|-------|---------------|-------------|
| D-1 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every `LOG_MODULE_REGISTER()` and `LOG_MODULE_DECLARE()` | The Zephyr logging macros define `__log_level`, `__log_current_const_data` and `__log_current_dynamic_data` in the calling file. The identifiers belong to Zephyr, which reserves the names for itself | Inline, on the line above each `LOG_MODULE_REGISTER()` and `LOG_MODULE_DECLARE()` |
| D-2 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every `STRUCT_SECTION_FOREACH()` | The Zephyr iterable-section macro declares the linker symbols `_<type>_list_start` and `_<type>_list_end`. The identifiers belong to Zephyr, which reserves the names for itself | Inline, on the line above each `STRUCT_SECTION_FOREACH()` |
| D-3 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every `ZBUS_CHAN_DEFINE()`, and every async listener (`ZBUS_ASYNC_LISTENER_DEFINE()`, also through `MODULE_RUNTIME_LISTENER_DEFINE()`) | The Zephyr zbus macros define `_zbus_chan_data_<channel>` and `_zbus_message_<channel>`, or `_zbus_obs_data_<listener>`, `_zbus_observer_work_<listener>` and `_zbus_observer_work_fifo_<listener>`, in the calling file. The identifiers belong to Zephyr, which reserves the names for itself | Inline, on the line above each of these macros |
| D-4 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every device definition: `DEVICE_DT_DEFINE()`, `DEVICE_DT_INST_DEFINE()` and `PM_DEVICE_DT_INST_DEFINE()`, reported on the line that expands them (`DT_INST_FOREACH_STATUS_OKAY()` in a driver) | The Zephyr device macros define `__devstate_<device>` and `__init_<device>`, and `__pm_device_<device>` with `CONFIG_PM_DEVICE`, in the calling file. The identifiers belong to Zephyr, which reserves the names for itself | Inline, on the line above the line that expands them |
| D-5 | P6 (`-Wtype-limits`, part of `-Wextra`) | The include of `<zephyr/usb/usbd.h>` in `lib/transport/usb/usb_transport_device.h`, the only include of the USB device stack API in the USB transport | The inline function `usbd_msg_type_string()` of the Zephyr header `<zephyr/usb/usbd_msg.h>` compares a value of an enumeration whose constants are all non-negative with 0. The Arm compiler gives the enumeration an unsigned type and reports the comparison as always true. The code belongs to Zephyr | `#pragma GCC diagnostic` push/ignored/pop around the include |
| D-6 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every `INPUT_CALLBACK_DEFINE()` | The Zephyr input macro defines the iterable-section entry `_input_callback__<callback>` in the calling file. The identifier belongs to Zephyr, which reserves the names for itself | Inline, on the line above each `INPUT_CALLBACK_DEFINE()` |
| D-7 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | `__wrap_console_read()` and `__real_console_read()` in `lib/bootloader/recovery/recovery_supervision.c` | The GNU linker option `--wrap=console_read` links the references of MCUboot to `console_read()` to `__wrap_console_read()`, and `__real_console_read()` to the function of MCUboot: the linker sets these names. The supervision of recovery mode sees the lines that serial recovery reads this way, without a change to MCUboot | Inline, on the line above each declaration and the definition |
| D-8 | P6 (`-Wignored-qualifiers`, part of `-Wextra`) | `lib/bootloader/security_counter/security_counter_mcuboot.c`, `lib/bootloader/key_revocation/key_revocation_mcuboot.c`, `lib/bootloader/update_report/update_report_mcuboot.c` | With the medium profile of fault injection hardening, MCUboot defines `fih_ret` as a `volatile int`. Its headers (`bootutil/fault_injection_hardening.h`, `bootutil/security_cnt.h`, and `bootutil/image.h` through `bootutil/bootutil_public.h`) declare functions that return it, and the security counter file defines the counter functions of MCUboot with the same type, the key revocation file `boot_key_is_valid()` (`bootutil/key_revocation.h`): the compiler reports the qualifier as ignored on each. The type belongs to MCUboot | `COMPILE_OPTIONS -Wno-ignored-qualifiers` of each file in its `CMakeLists.txt`: the definitions of the security counter and key revocation files are affected, not only an include, and the update report file needs the swap type API of `bootutil/bootutil_public.h` |
| D-9 | Rule 21.2 (`clang-diagnostic-reserved-identifier`) | Every `SYS_INIT()` | The Zephyr init macro defines the init entry `__init_<function>` in the calling file. The identifier belongs to Zephyr, which reserves the names for itself | Inline, on the line above each `SYS_INIT()` |
