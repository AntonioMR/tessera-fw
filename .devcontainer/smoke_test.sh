#!/bin/bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Smoke test of the development image: checks the tools, builds the firmware for every target and
# runs the unit and integration tests and the host script tests.
#
# Run inside the container, from the west workspace root (the parent of firmware/), after
# `west update` and `west patch apply`. Outputs go to firmware/build/smoke/, which is git-ignored.

set -euo pipefail

output_directory=firmware/build/smoke

echo "=== Tools"
west --version
renode --version | head -n 1
usbip version
ip -V
modprobe --version | head -n 1
echo "smpmgr $(smpmgr --version)"
test -x /usr/bin/JLinkExe && echo "J-Link installed"
test-python -c "import robot, smartcard; print('Robot Framework', robot.__version__)"
# python-fido2 has no __version__: its version comes from the package metadata.
test-python -c "import fido2, importlib.metadata as m; print('python-fido2', m.version('fido2'))"
test -x "$(command -v fido2-token)" && echo "libfido2 tools installed"
test-python - <<'EOF'
import plistlib

with open("/usr/lib/pcsc/drivers/ifd-ccid.bundle/Contents/Info.plist", "rb") as stream:
    info = plistlib.load(stream)
assert ("0x1209", "0x0001") in zip(info["ifdVendorID"], info["ifdProductID"])
print("libccid lists 1209:0001")
EOF
pre-commit --version
# awk reads the whole output: an early exit (head, grep -m) would break the pipe under pipefail.
CodeChecker version | awk '/Base package version/ && !shown { print; shown = 1 }'
clang --version | awk 'NR == 1'
clang-tidy --version | awk '/LLVM version/'
cppcheck --version
echo "Doxygen $(doxygen --version)"
dot -V 2>&1

rm -rf "${output_directory}"

echo "=== Build tessera/nrf52840"
west build -b tessera/nrf52840 -d "${output_directory}/tessera" firmware/app

echo "=== Build native_sim"
west build -b native_sim -d "${output_directory}/native_sim" firmware/app

echo "=== Ztest suites on native_sim"
west twister -T firmware/tests -p native_sim \
    --coverage --coverage-tool gcovr --coverage-basedir firmware \
    --outdir "${output_directory}/twister"

echo "=== Host script tests"
test-python -m pytest -q -p no:cacheprovider firmware/tests/host

echo "=== Smoke test passed"
