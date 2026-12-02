#!/usr/bin/env bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs Zephyr's checkpatch on the changed lines, with the Zephyr configuration (.checkpatch.conf).
#
# Usage:
#   scripts/checkpatch.sh                    staged changes (pre-commit hook)
#   scripts/checkpatch.sh <revision-range>   changes of a range, for example origin/master..HEAD
#
# checkpatch.pl is taken from the Zephyr tree of the west workspace: $ZEPHYR_BASE if set,
# otherwise the zephyr.base entry of .west/config, searched upwards from this repository.

set -euo pipefail

repository_root="$(git -C "$(dirname "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)"

find_zephyr_base() {
	if [[ -n "${ZEPHYR_BASE:-}" ]]; then
		echo "${ZEPHYR_BASE}"
		return
	fi
	local directory="${repository_root}"
	while [[ "${directory}" != "/" ]]; do
		if [[ -f "${directory}/.west/config" ]]; then
			local base
			base="$(git config --file "${directory}/.west/config" zephyr.base || true)"
			if [[ -n "${base}" ]]; then
				echo "${directory}/${base}"
				return
			fi
		fi
		directory="$(dirname "${directory}")"
	done
	echo "checkpatch.sh: Zephyr tree not found" \
		"(set ZEPHYR_BASE or run inside the west workspace)" >&2
	exit 2
}

zephyr_base="$(find_zephyr_base)"

# checkpatch reads .checkpatch.conf from the current directory.
cd "${repository_root}"

if [[ $# -eq 0 ]]; then
	diff_arguments=(--cached)
else
	diff_arguments=("$1")
fi

# The patches of other projects (zephyr/patches/) are diffs themselves, with the format of their
# project: left out.
git diff --no-ext-diff "${diff_arguments[@]}" -- . ':(exclude)*.patch' |
	perl "${zephyr_base}/scripts/checkpatch.pl" --mailback --no-tree \
		--typedefsfile="${zephyr_base}/scripts/checkpatch/typedefsfile" -
