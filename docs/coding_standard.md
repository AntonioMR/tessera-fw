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
| Test code: `tests/` (Ztest suites, shared mocks) | Style, formatting, naming and project rules. The MISRA subset and static analysis are not applied: Ztest and FFF macros violate it by design, and test code does not ship |
| Python: `scripts/`, `tests/host/`, `renode/` | Python style (§4.3) |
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
- **Abbreviated roots:** a long root may be abbreviated only when agreed and listed below.

| Module | Approved prefix |
|--------|-----------------|
| — | — |

### 3.3 P3 — No dynamic allocation

Our code does not allocate memory at run time: no `malloc()`/`free()` (Rule 21.3), and no
`k_malloc()`, `k_calloc()`, `k_free()`, `k_heap_alloc()` or `sys_heap_*()`. Memory is defined
statically (`K_THREAD_STACK_DEFINE`, `K_MEM_SLAB_DEFINE`, static buffers). Zephyr subsystems that
allocate internally from pools sized by Kconfig (zbus, net_buf) are allowed.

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
  The sysbuild images (MCUboot, b0) and third-party code keep their own warning set.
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
and YAML, UTF-8, LF line endings, final newline, no trailing whitespace, 100-column lines.

### 4.3 Python

Python code is formatted and linted with ruff (`.ruff.toml`), with the rule selection and settings of
Zephyr's Python style. The Renode scripts and models (`renode/`) are excluded: they run in Renode's
IronPython 2.7 engine, with globals injected by Renode, so ruff can neither parse nor check them.

### 4.4 Kconfig, devicetree, CMake and YAML

Zephyr style for each language (`doc/contribute/style/` of the reference version). YAML files are
checked with yamllint, using a copy of Zephyr's `.yamllint`.

## 5. Enforcement

| Check | Rules | Pre-commit | CI |
|-------|-------|------------|----|
| Whitespace, final newline, LF line endings, merge markers, large files | §4.2 | Yes | Yes |
| clang-format | §2.2, §4.1 | Yes | Yes |
| checkpatch (`scripts/checkpatch.sh`, changed lines only) | §2.2 | Yes (staged changes) | Yes (changes of the pull request) |
| H1 include check (`scripts/check_hardware_isolation.py`) | P5 | Yes | Yes |
| ruff, yamllint | §4.3, §4.4 | Yes | Yes |
| gitlint (`.gitlint`, body structure rule in `scripts/gitlint/`) | P7 | Yes (commit message) | Yes (commits of the pull request) |
| Compiler warnings | P6 | — | Every build |
| CodeChecker: clang-tidy, Clang Static Analyzer, cppcheck | §2.1, P3, P4 | — | Yes |
| cppcheck MISRA addon, Zephyr subset | §2.1 | — | Yes |

P1 and P2 are checked in review. Static analysis runs on the `tessera/nrf52840` build of the
application and reports product code only (§1). The policy is zero findings, with no baseline: a
finding is fixed or recorded as a deviation (§6).

### 5.1 Running the CI checks locally

The checks that pre-commit leaves to CI (builds with warnings, static analysis, MISRA, gitlint over
every commit of the branch) are slow, so they do not run on every commit. One script runs all of
them locally, with the same commands as CI, which calls the same script:

```bash
scripts/run_static_checks.sh            # every check
scripts/run_static_checks.sh --help     # list of checks, to run a single one
```

It runs from the repository root, in the development container, which has every tool installed.
Running it before opening a pull request means the static-checks job will not fail.

## 6. Deviations

A deviation is a documented, justified exception to a rule. A rule is not broken without one.

### 6.1 Process

1. The deviation is added to the table below in the same pull request that needs it.
2. The suppression is local to the affected code, with a comment that gives the deviation
   identifier:
   - CodeChecker: `/* codechecker_suppress [checker] D-n: reason */` on the line above.
   - cppcheck: `/* cppcheck-suppress misra-c2012-X.Y ; D-n */` on the line above.
   - Compiler warnings: `#pragma GCC diagnostic` push/ignored/pop around the code, with the
     identifier in a comment.
3. A deviation that applies to a whole rule (for example, a construct that every Zephyr macro
   expands to) is suppressed in the tool configuration instead, and the table states it.

### 6.2 Deviation list

| ID | Rule | Scope | Justification | Suppression |
|----|------|-------|---------------|-------------|
| — | — | — | — | — |
