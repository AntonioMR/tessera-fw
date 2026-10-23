#!/usr/bin/env bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs the Robot Framework suites on the Tessera Renode platform: the platform self-test
# (renode/tests/) and the L3 system suites (tests/system/), on the debug application image built
# without bootloaders. CI runs this same script.
#
# Usage: scripts/run_renode_tests.sh [options] [suite ...]
#
# Suites: .robot files, relative to the repository root (default: every suite of renode/tests/
# and tests/system/). Tests tagged needs-hw are excluded.
#
# Options:
#   --jobs N      parallel tests (default: 1)
#   --timeout S   time limit of the whole run, in seconds (default: 900)
#   --no-build    use the image already in build/renode
#   --help        this help
#
# The results (robot_output.xml, log.html, report.html, logs/) go to build/renode-tests/, which
# is emptied first. Runs from the repository root, in the development container.

set -euo pipefail

script_path="$(realpath "${BASH_SOURCE[0]}")"
repository_root="$(git -C "$(dirname "${script_path}")" rev-parse --show-toplevel)"
cd "${repository_root}"

# The suites load this image by default (APPLICATION_ELF).
build_directory=build/renode
results_directory=build/renode-tests
application_elf="${build_directory}/zephyr/zephyr.elf"
build=true
jobs=1
run_timeout=900
test_timeout=120

# The help is the comment that follows the license header.
usage() {
	sed -n '6,/^$/{s/^# \{0,1\}//p}' "${script_path}"
}

suites=()
while [[ $# -gt 0 ]]; do
	case "$1" in
	--jobs)
		jobs="$2"
		shift 2
		;;
	--timeout)
		run_timeout="$2"
		shift 2
		;;
	--no-build)
		build=false
		shift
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
		if [[ ! -f "$1" ]]; then
			echo "No such suite: $1" >&2
			exit 2
		fi
		suites+=("$(realpath "$1")")
		shift
		;;
	esac
done
if [[ ${#suites[@]} -eq 0 ]]; then
	mapfile -t suites < <(find "${repository_root}/renode/tests" \
		"${repository_root}/tests/system" -name '*.robot' | sort)
fi

if [[ "${build}" == true ]]; then
	echo "=== build: debug image without bootloaders"
	west build -p always -b tessera/nrf52840 --no-sysbuild -d "${build_directory}" app
fi

# Without an image Renode runs from an erased flash forever and ignores SIGTERM.
if [[ ! -f "${application_elf}" ]]; then
	echo "No application image: ${application_elf}" >&2
	exit 1
fi

# The renode-test launcher always writes its results to the current directory.
rm -rf "${results_directory}"
mkdir -p "${results_directory}"
cd "${results_directory}"

echo "=== Renode: ${#suites[@]} suites"
printf '  %s\n' "${suites[@]#"${repository_root}/"}"
run_status=0
timeout -k 30 "${run_timeout}" renode-test \
	--jobs "${jobs}" \
	--test-timeout "${test_timeout}" \
	--exclude needs-hw \
	"${suites[@]}" || run_status=$?

case "${run_status}" in
0) echo "All Renode tests passed." ;;
124 | 137)
	echo "The Renode run exceeded ${run_timeout} s and was stopped." >&2
	;;
*) echo "Renode tests failed (exit status ${run_status})." >&2 ;;
esac
exit "${run_status}"
