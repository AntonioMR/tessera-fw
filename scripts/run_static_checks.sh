#!/usr/bin/env bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs the checks of the coding standard that pre-commit does not run on every commit
# (docs/coding_standard.md §5.1). CI runs this same script (.github/workflows/ci.yml).
#
# Usage: scripts/run_static_checks.sh [options] [check ...]
#
# Checks (default: all, in this order):
#   pre-commit       every pre-commit hook on every file
#   checkpatch       checkpatch on the changes of the branch (base...HEAD)
#   gitlint          commit messages of the branch (base..HEAD)
#   documentation    API documentation of the product code with Doxygen, warnings as errors
#                    (build/static-checks/documentation/); needs no west workspace
#   static-analysis  CodeChecker on the product code (dedicated build, all modules enabled)
#   builds           tessera/nrf52840 (sysbuild) and native_sim builds, warnings as errors, the
#                    release image with its build checks (tests/build), and the footprint of the
#                    tessera/nrf52840 images (build/static-checks/footprint/)
#
# Options:
#   --base REF   base of the branch for checkpatch and gitlint (default: origin/master)
#   --jobs N     parallel build and analysis jobs (default: number of CPUs)
#   --help       this help
#
# Runs from the repository root, in the development container.

set -euo pipefail

script_path="$(realpath "${BASH_SOURCE[0]}")"
repository_root="$(git -C "$(dirname "${script_path}")" rev-parse --show-toplevel)"
cd "${repository_root}"

all_checks=(pre-commit checkpatch gitlint documentation static-analysis builds)
base_reference=origin/master
jobs="$(nproc)"
output_directory=build/static-checks
static_analysis_directory=scripts/static_analysis

# The help is the comment that follows the license header.
usage() {
	sed -n '6,/^$/{s/^# \{0,1\}//p}' "${script_path}"
}

section() {
	echo
	echo "=== $1"
}

# checkpatch and the hardware isolation check need the Zephyr tree, the builds and the static
# analysis the west workspace. A workspace that has only been initialised and updated has no
# zephyr.base in .west/config, and the hooks run without the toolchain environment, where west is
# not available, so it is resolved here, by the checks that need it only.
require_zephyr_base() {
	if [[ -z "${ZEPHYR_BASE:-}" ]]; then
		ZEPHYR_BASE="$(west list -f '{abspath}' zephyr)"
		export ZEPHYR_BASE
	fi
}

check_pre_commit() {
	section "pre-commit: every hook on every file"
	require_zephyr_base
	pre-commit run --all-files --show-diff-on-failure
}

check_checkpatch() {
	section "checkpatch: ${base_reference}...HEAD"
	require_zephyr_base
	scripts/checkpatch.sh "${base_reference}...HEAD"
}

check_gitlint() {
	section "gitlint: ${base_reference}..HEAD"
	if [[ -z "$(git rev-list "${base_reference}..HEAD")" ]]; then
		echo "No commits on top of ${base_reference}."
		return
	fi
	gitlint --commits "${base_reference}..HEAD"
}

check_documentation() {
	section "documentation: Doxygen on the product code (docs/doxygen/Doxyfile)"
	local documentation_directory="${output_directory}/documentation"
	local status=0
	local file
	local missing_files=()

	# Doxygen skips a file without a @file block, and everything in it, without a warning.
	# The directories are the INPUT of the Doxyfile.
	while IFS= read -r file; do
		if ! grep -q -E '^ \* @file$' "${file}"; then
			missing_files+=("${file}")
		fi
	done < <(find include app/src lib drivers -type f -name '*.[ch]' | sort)
	if [[ ${#missing_files[@]} -gt 0 ]]; then
		echo "Files without a @file block (docs/coding_standard.md P11):"
		printf '  %s\n' "${missing_files[@]}"
		status=1
	fi

	# The output of a previous run must never be taken for the current one.
	rm -rf "${documentation_directory}"
	mkdir -p "${documentation_directory}"
	if ! TESSERA_DOCUMENTATION_REVISION="$(git rev-parse --short HEAD)" \
		doxygen docs/doxygen/Doxyfile; then
		echo "Doxygen warnings, also in ${documentation_directory}/warnings.log:" \
			"document every symbol (docs/coding_standard.md P11)."
		status=1
	fi
	echo "Documentation: ${documentation_directory}/html/index.html"
	return "${status}"
}

check_static_analysis() {
	section "static analysis: CodeChecker on the product code"
	local build_directory="${output_directory}/static-analysis-build"
	local results_directory="${output_directory}/static-analysis-results"
	local skipfile="${static_analysis_directory}/codechecker_skipfile.txt"
	require_zephyr_base

	west build -p always -b tessera/nrf52840 --no-sysbuild -d "${build_directory}" \
		-o="-j${jobs}" app -- \
		-DEXTRA_CONF_FILE="${repository_root}/${static_analysis_directory}/all_modules.conf"

	# Results of a previous run must never be reported as the current ones.
	rm -rf "${results_directory}"
	CodeChecker analyze "${build_directory}/compile_commands.json" \
		--config "${static_analysis_directory}/codechecker.yaml" \
		--skip "${skipfile}" \
		--jobs "${jobs}" \
		--keep-gcc-include-fixed --keep-gcc-intrin \
		--output "${results_directory}"

	# Exit status of parse: 0 no report, 2 reports, anything else an error.
	local parse_status=0
	CodeChecker parse "${results_directory}" \
		--skip "${skipfile}" \
		--trim-path-prefix "$(dirname "${repository_root}")/" ||
		parse_status=$?
	case "${parse_status}" in
	0) echo "No static analysis findings." ;;
	2)
		echo "Static analysis findings: fix them or record a deviation" \
			"(docs/coding_standard.md §6)."
		return 1
		;;
	*)
		echo "CodeChecker parse failed (exit status ${parse_status})."
		return 1
		;;
	esac
}

check_builds() {
	section "builds: tessera/nrf52840 and native_sim, warnings as errors"
	require_zephyr_base
	west build -p always -b tessera/nrf52840 -d "${output_directory}/tessera" \
		-o="-j${jobs}" app
	west build -p always -b native_sim -d "${output_directory}/native_sim" \
		-o="-j${jobs}" app

	section "builds: tessera/nrf52840 release image and its build checks"
	west build -p always -b tessera/nrf52840 -d "${output_directory}/tessera-release" \
		-o="-j${jobs}" app -- -DFILE_SUFFIX=release
	test-python -m pytest tests/build --release-build "${output_directory}/tessera-release"

	section "builds: footprint of the tessera/nrf52840 images"
	local footprint_directory="${output_directory}/footprint"
	rm -rf "${footprint_directory}"
	test-python scripts/report_footprint.py \
		"${output_directory}/tessera" "${output_directory}/tessera-release" \
		--output-dir "${footprint_directory}" --revision "$(git rev-parse --short HEAD)"
	# Symbol-level ROM and RAM reports of the application image
	local build application_directory report
	for build in tessera tessera-release; do
		application_directory="${output_directory}/${build}/app"
		cmake --build "${application_directory}" --target rom_report ram_report \
			> "${footprint_directory}/${build}-app-rom-ram.txt"
		for report in rom ram; do
			cp "${application_directory}/${report}.json" \
				"${footprint_directory}/${build}-app-${report}.json"
		done
	done
}

selected_checks=()
while [[ $# -gt 0 ]]; do
	case "$1" in
	--base)
		base_reference="$2"
		shift 2
		;;
	--jobs)
		jobs="$2"
		shift 2
		;;
	--help | -h)
		usage
		exit 0
		;;
	-*)
		echo "Unknown option: $1" >&2
		usage >&2
		exit 2
		;;
	*)
		if [[ ! " ${all_checks[*]} " =~ " $1 " ]]; then
			echo "Unknown check: $1 (checks: ${all_checks[*]})" >&2
			exit 2
		fi
		selected_checks+=("$1")
		shift
		;;
	esac
done
if [[ ${#selected_checks[@]} -eq 0 ]]; then
	selected_checks=("${all_checks[@]}")
fi

# Every selected check runs, so that one report shows all failures. Each one runs in a subshell
# with errexit: called from an if, bash would ignore errexit inside the function, and a failed
# command followed by a successful one would go unnoticed.
failed_checks=()
for check in "${selected_checks[@]}"; do
	set +e
	(
		set -e
		"check_${check//-/_}"
	)
	check_status=$?
	set -e
	if [[ ${check_status} -ne 0 ]]; then
		failed_checks+=("${check}")
	fi
done

section "summary"
if [[ ${#failed_checks[@]} -gt 0 ]]; then
	echo "Failed: ${failed_checks[*]}"
	exit 1
fi
echo "Passed: ${selected_checks[*]}"
