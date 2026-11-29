#!/usr/bin/env bash
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Connects the USB device of the native_sim application to the Linux USB stack over USB/IP, for
# the tests of tests/usbip/ and for manual sessions. The application is the native_sim build with
# app/usbip.conf: its USB/IP server listens on 192.0.2.1, behind the TAP interface zeth.
#
# Usage: scripts/usbip_device.sh [options] <command>
#
# Commands:
#   network   create zeth (192.0.2.2/24), owned by the user that runs the firmware. Run it
#             before the firmware starts: the firmware opens zeth at start-up.
#   attach    wait until the firmware exports its device, attach it, wait until Linux has
#             configured it, and print its bus ID (for example 3-1)
#   detach    detach the devices attached from the firmware
#
# Options:
#   --user NAME   owner of zeth (default: the user that called sudo, else the current user)
#   --timeout S   time limit of attach, in seconds (default: 30)
#   --help        this help
#
# Needs root (sudo), the usbip and ip tools, and the vhci-hcd module in the host kernel
# (sudo modprobe vhci-hcd, on the host). In a container: --privileged and --volume=/dev:/dev.
# The attached device belongs to the host kernel, which binds its own drivers to it.

set -euo pipefail

script_path="$(realpath "${BASH_SOURCE[0]}")"

# CONFIG_NET_CONFIG_MY_IPV4_ADDR of app/usbip.conf, and the Linux side of the TAP interface that
# the native_sim Ethernet driver opens (CONFIG_ETH_NATIVE_TAP_DRV_NAME).
server=192.0.2.1
interface=zeth
interface_address=192.0.2.2/24
vhci=/sys/devices/platform/vhci_hcd.0
owner="${SUDO_USER:-$(id -un)}"
attach_timeout=30
command=""

# The help is the comment that follows the license header.
usage() {
	sed -n '6,/^$/{s/^# \{0,1\}//p}' "${script_path}"
}

fail() {
	echo "usbip_device.sh: $*" >&2
	exit 1
}

# Creates zeth for the owner, or recreates it if another user owns it: the firmware, which does
# not run as root, can only open a TAP interface that it owns.
create_network() {
	local owner_id

	owner_id="$(id -u "${owner}")" || fail "unknown user ${owner}"
	if ip link show "${interface}" > /dev/null 2>&1 &&
		[[ "$(cat "/sys/class/net/${interface}/owner")" != "${owner_id}" ]]; then
		ip link delete "${interface}"
	fi
	if ! ip link show "${interface}" > /dev/null 2>&1; then
		ip tuntap add dev "${interface}" mode tap user "${owner}"
	fi
	ip address replace "${interface_address}" dev "${interface}"
	ip link set "${interface}" up
	# Linux acknowledges each TCP segment from the firmware at once (quickack). The TCP stack of
	# the firmware holds a small segment until the previous one is acknowledged (Nagle), and the
	# USB/IP server sends the reply of an IN transfer in two segments: a delayed acknowledgment
	# would hold every IN transfer for tens of milliseconds.
	ip route replace "${server}/32" dev "${interface}" quickack 1
}

# Bus ID of the first device that the server exports, as the server names it (1-1), or nothing.
exported_bus_id() {
	usbip list --remote="${server}" 2> /dev/null |
		sed -n 's/^ *\([0-9]*-[0-9.]*\): .*/\1/p' | head -n 1
}

# Bus ID that Linux gives to the device attached from the server (3-1), or nothing.
attached_bus_id() {
	usbip port 2> /dev/null |
		sed -n "s|^ *\([0-9]*-[0-9.]*\) -> usbip://${server}:.*|\1|p" | head -n 1
}

# vhci-hcd ports of the devices attached from the server.
attached_ports() {
	usbip port 2> /dev/null | awk -v remote="usbip://${server}:" '
		/^Port [0-9]+:/ { port = $2; sub(":", "", port) }
		index($0, remote) { print port + 0 }'
}

# True once Linux has selected a configuration of the device.
configured() {
	local value

	value="$(cat "/sys/bus/usb/devices/$1/bConfigurationValue" 2> /dev/null || true)"
	[[ -n "${value}" && "${value}" != 0 ]]
}

attach_device() {
	local deadline=$((SECONDS + attach_timeout))
	local remote_bus_id=""
	local local_bus_id=""

	until remote_bus_id="$(exported_bus_id)" && [[ -n "${remote_bus_id}" ]]; do
		((SECONDS < deadline)) || fail "${server} exported no device in ${attach_timeout} s"
		sleep 0.2
	done
	usbip attach --remote="${server}" --busid="${remote_bus_id}" >&2
	until local_bus_id="$(attached_bus_id)" && [[ -n "${local_bus_id}" ]] &&
		configured "${local_bus_id}"; do
		((SECONDS < deadline)) || fail "device not configured in ${attach_timeout} s"
		sleep 0.2
	done
	echo "${local_bus_id}"
}

# vhci-hcd ports in use (status 6), from the status file of the driver.
used_ports() {
	awk '$2 ~ /^[0-9]+$/ && $3 == "006" { print $2 + 0 }' "${vhci}/status"
}

detach_devices() {
	local port

	if usbip port > /dev/null 2>&1; then
		for port in $(attached_ports); do
			usbip detach --port="${port}" >&2
		done
		return
	fi
	# usbip cannot list the ports while the USB/IP connection of one of them died without
	# closing (the firmware ended with its device attached): detach every port in use, through
	# the driver.
	for port in $(used_ports); do
		echo "${port}" > "${vhci}/detach"
		echo "usbip_device.sh: port ${port} detached through ${vhci}" >&2
	done
}

while (($# > 0)); do
	case "$1" in
	--user)
		owner="$2"
		shift 2
		;;
	--timeout)
		attach_timeout="$2"
		shift 2
		;;
	--help)
		usage
		exit 0
		;;
	network | attach | detach)
		command="$1"
		shift
		;;
	*)
		usage >&2
		exit 2
		;;
	esac
done

[[ -n "${command}" ]] || {
	usage >&2
	exit 2
}
[[ "$(id -u)" -eq 0 ]] || fail "needs root: run it with sudo"

case "${command}" in
network)
	command -v ip > /dev/null || fail "the ip tool (iproute2) is missing"
	create_network
	;;
attach)
	command -v usbip > /dev/null || fail "the usbip tool is missing"
	[[ -d "${vhci}" ]] || fail "vhci-hcd is not loaded: run sudo modprobe vhci-hcd on the host"
	attach_device
	;;
detach)
	command -v usbip > /dev/null || fail "the usbip tool is missing"
	detach_devices
	;;
esac
