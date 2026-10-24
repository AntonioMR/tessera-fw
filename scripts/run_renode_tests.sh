#!/usr/bin/env bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs the Robot Framework suites on the Tessera Renode platform: the platform self-test
# (renode/tests/) and the L3 system suites (tests/system/). CI runs this same script.
#
# Images, built for the selected suites only: the debug application without bootloaders
# (build/renode) and, for the suites that run the signed boot chain, the debug and release
# sysbuild builds (build/renode-boot-chain, build/renode-boot-chain-release) with the MCUboot
# test images of scripts/make_boot_test_images.py. Builds are incremental: an unchanged image is
# not rebuilt.
#
# Usage: scripts/run_renode_tests.sh [options] [suite ...]
#
# Suites: .robot files, relative to the repository root (default: every suite of renode/tests/
# and tests/system/). Tests tagged needs-hw are excluded.
#
# Options:
#   --jobs N      parallel tests (default: 1)
#   --timeout S   time limit of the whole run, in seconds (default: 900)
#   --no-build    use the images already built
#   --help        this help
#
# The results (robot_output.xml, log.html, report.html, logs/) go to build/renode-tests/, which
# is emptied first. Runs from the repository root, in the development container.

set -euo pipefail

script_path="$(realpath "${BASH_SOURCE[0]}")"
repository_root="$(git -C "$(dirname "${script_path}")" rev-parse --show-toplevel)"
cd "${repository_root}"

# The suites load these images by default (APPLICATION_ELF, BOOT_CHAIN_BUILD,
# BOOT_CHAIN_RELEASE_BUILD).
application_build=build/renode
boot_chain_build=build/renode-boot-chain
boot_chain_release_build=build/renode-boot-chain-release
results_directory=build/renode-tests
application_elf="${application_build}/zephyr/zephyr.elf"
merged_hex=merged_tessera_nrf52840.hex
# A suite that sets up the badge with this keyword runs the signed boot chain.
boot_chain_keyword="Prepare The Badge With The Boot Chain"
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

needs_application=false
needs_boot_chain=false
for suite in "${suites[@]}"; do
	if grep -q "${boot_chain_keyword}" "${suite}"; then
		needs_boot_chain=true
	else
		needs_application=true
	fi
done

if [[ "${build}" == true ]]; then
	if [[ "${needs_application}" == true ]]; then
		echo "=== build: debug image without bootloaders"
		west build -b tessera/nrf52840 --no-sysbuild -d "${application_build}" app
	fi
	if [[ "${needs_boot_chain}" == true ]]; then
		echo "=== build: signed boot chain, debug and release"
		west build -b tessera/nrf52840 -d "${boot_chain_build}" app
		west build -b tessera/nrf52840 -d "${boot_chain_release_build}" app \
			-- -DFILE_SUFFIX=release
		echo "=== MCUboot test images"
		python3 scripts/make_boot_test_images.py "${boot_chain_build}"
	fi
fi

# Without an image Renode runs from an erased flash forever and ignores SIGTERM.
required_images=()
if [[ "${needs_application}" == true ]]; then
	required_images+=("${application_elf}")
fi
if [[ "${needs_boot_chain}" == true ]]; then
	required_images+=("${boot_chain_build}/${merged_hex}"
		"${boot_chain_release_build}/${merged_hex}"
		"${boot_chain_build}/boot-test-images/s1_erased.hex")
fi
for image in "${required_images[@]}"; do
	if [[ ! -f "${image}" ]]; then
		echo "No image: ${image}" >&2
		exit 1
	fi
done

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
