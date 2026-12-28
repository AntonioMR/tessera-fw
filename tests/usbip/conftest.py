# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""End-to-end tests of the USB device over USB/IP (L2).

The Twister scenario tessera.application.usbip (app/sample.yaml) builds the application for
native_sim with app/usbip.conf, starts it (the dut fixture of the Twister pytest harness, one
instance for the whole session) and runs these tests. The firmware exports its USB device over
USB/IP, and scripts/usbip_device.sh attaches it to the Linux USB stack, which enumerates it and
binds its own class drivers to it, as for a badge plugged into a USB port.

The set-up of the host is in tests/README.md. Without it the tests are skipped, except in CI
(environment variable CI), where they fail.

Three scenarios run these tests: tessera.application.usbip, with the application in Run on
battery; tessera.application.usbip.error, built for another hardware revision so that the
application enters the Error state at start-up (marker error_state); and
tessera.application.usbip.usb_powered, with the application in Run on USB power, a paired secure
element and the shell that presses BOOT and USER (marker usb_powered). One firmware instance with
USB/IP can run at a time (it needs the TAP interface and port 3240): each session takes a lock
first.
"""

import fcntl
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
USBIP_DEVICE = REPOSITORY_ROOT / "scripts" / "usbip_device.sh"
VHCI = Path("/sys/devices/platform/vhci_hcd.0")
USB_DEVICES = Path("/sys/bus/usb/devices")
CONFIG_LINE = re.compile(r"^(CONFIG_\w+)=(.*)$")
# Logged by the USB transport once the device is on the bus of the virtual host controller.
DEVICE_ON_THE_BUS = "USB device on the bus"
START_TIMEOUT = 30.0  # seconds
SCRIPT_TIMEOUT = 60.0
DRIVER_TIMEOUT = 10.0
# Interface class without a kernel driver: CCID, claimed from user space by pcscd through libusb.
CCID_INTERFACE_CLASS = "0b"
# Held for the whole session: one firmware instance with USB/IP at a time.
SESSION_LOCK = Path(tempfile.gettempdir()) / "tessera-usbip.lock"
# smpmgr, the SMP client of the management interface, with the plugin of the badge groups.
SMPMGR = "smpmgr"
SMPMGR_PLUGIN_DIRECTORY = REPOSITORY_ROOT / "scripts" / "smpmgr"
SMPMGR_RESPONSE_TIMEOUT = 5.0  # seconds, for each request
SMPMGR_PROCESS_TIMEOUT = 60.0
SMPMGR_ENVIRONMENT = {**os.environ, "PYTHONUTF8": "1"}


def pytest_configure(config):
    config.addinivalue_line("markers", "verifies(*identifiers): requirements verified by the test")
    config.addinivalue_line(
        "markers", "error_state: runs with the application in the Error state (own scenario)"
    )
    config.addinivalue_line(
        "markers", "reboots_device: ends the firmware instance; runs after the other tests"
    )
    config.addinivalue_line(
        "markers",
        "usb_powered: runs with the application in Run on USB power and a paired secure element "
        "(own scenario)",
    )


def pytest_collection_modifyitems(config, items):
    """Run the tests that reboot the firmware last: the session shares one firmware instance.

    The sort is stable: the other tests keep their order.
    """
    items.sort(key=lambda item: item.get_closest_marker("reboots_device") is not None)


def unavailable(reason: str) -> None:
    """Fail in CI, where USB/IP must be available, and skip elsewhere."""
    if os.environ.get("CI"):
        pytest.fail(reason)
    pytest.skip(reason)


def run_usbip_device(*arguments: str) -> subprocess.CompletedProcess:
    """Run scripts/usbip_device.sh as root: directly as root, through sudo otherwise."""
    command = [str(USBIP_DEVICE), *arguments]
    if os.geteuid() != 0:
        command = ["sudo", "--non-interactive", *command]
    return subprocess.run(
        command, capture_output=True, text=True, timeout=SCRIPT_TIMEOUT, check=False
    )


def read_configuration(path: Path) -> dict[str, str]:
    """Symbols of a Kconfig .config file: set symbols with their value, unset ones absent."""
    configuration = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = CONFIG_LINE.match(line)
        if match:
            configuration[match.group(1)] = match.group(2)
    return configuration


class AttachedDevice:
    """The USB device of the firmware, attached to Linux, as sysfs shows it."""

    def __init__(self) -> None:
        self.bus_id = ""
        self.attach()

    @property
    def path(self) -> Path:
        return USB_DEVICES / self.bus_id

    def attach(self) -> None:
        """Attach the device and wait until Linux has configured it."""
        result = run_usbip_device("attach")
        if result.returncode != 0:
            pytest.fail(f"usbip_device.sh attach failed: {result.stderr.strip()}")
        self.bus_id = result.stdout.strip()

    def detach(self) -> None:
        """Detach the device from Linux."""
        result = run_usbip_device("detach")
        if result.returncode != 0:
            pytest.fail(f"usbip_device.sh detach failed: {result.stderr.strip()}")

    def reattach(self) -> None:
        """Detach the device, then attach it again: Linux enumerates it again."""
        self.detach()
        self.attach()

    def attribute(self, name: str) -> str:
        """An attribute of the device in sysfs, for example idVendor."""
        return (self.path / name).read_text(encoding="utf-8").strip()

    def interfaces(self) -> list[Path]:
        """sysfs directories of the interfaces of the active configuration, in order."""
        return sorted(self.path.glob(f"{self.bus_id}:*"))

    def interface_class(self, interface: Path) -> str:
        """Class, subclass and protocol of an interface, for example 02/02/00."""
        return "/".join(
            (interface / name).read_text(encoding="utf-8").strip()
            for name in ("bInterfaceClass", "bInterfaceSubClass", "bInterfaceProtocol")
        )

    def wait_for_drivers(self, timeout: float = DRIVER_TIMEOUT) -> dict[str, str | None]:
        """Wait until Linux has bound a driver to every interface; return the driver of each.

        Drivers are bound after the configuration, and a driver module may be loaded first. The
        CCID interface has no kernel driver: it is not waited for.
        """
        deadline = time.monotonic() + timeout
        while True:
            drivers = {
                interface.name: (
                    (interface / "driver").resolve().name
                    if (interface / "driver").exists()
                    else None
                )
                for interface in self.interfaces()
                if not self.interface_class(interface).startswith(f"{CCID_INTERFACE_CLASS}/")
            }
            if (drivers and None not in drivers.values()) or time.monotonic() > deadline:
                return drivers
            time.sleep(0.1)

    def tty_name(self, interface: Path) -> str:
        """Name of the serial port that the CDC ACM driver created for an interface."""
        names = [entry.name for entry in (interface / "tty").iterdir()]
        assert len(names) == 1, f"{interface.name}: serial ports {names}"
        return names[0]


@pytest.fixture(scope="session", autouse=True)
def usbip_network():
    """The TAP interface of the firmware, created before it starts, and the session lock.

    Autouse fixtures of a scope run before the other fixtures of that scope, so this one runs
    before the dut fixture starts the firmware, which opens the interface at start-up. It ends
    last, after the firmware has stopped, and releases the lock then.
    """
    if not VHCI.is_dir():
        unavailable("vhci-hcd is not loaded: run sudo modprobe vhci-hcd on the host")
    with SESSION_LOCK.open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        result = run_usbip_device("network")
        if result.returncode != 0:
            unavailable(f"no TAP interface for the firmware: {result.stderr.strip()}")
        yield


@pytest.fixture(scope="session")
def application_configuration(dut) -> dict[str, str]:
    """Final Kconfig configuration of the application under test."""
    return read_configuration(dut.device_config.app_build_dir / "zephyr" / ".config")


@pytest.fixture(scope="session")
def version_record(dut) -> dict:
    """Record of the version information of the application under test, written by the build
    (scripts/firmware_version.py generate)."""
    path = dut.device_config.app_build_dir / "zephyr" / "tessera_version.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def usb_device(usbip_network, dut):
    """The USB device of the firmware attached to Linux, detached at the end of the session."""
    dut.readlines_until(regex=DEVICE_ON_THE_BUS, timeout=START_TIMEOUT)
    try:
        yield AttachedDevice()
    finally:
        run_usbip_device("detach")


@pytest.fixture(scope="session")
def management_port(usb_device) -> str:
    """Serial port of the management interface, for example /dev/ttyACM0."""
    usb_device.wait_for_drivers()
    for interface in usb_device.interfaces():
        if (interface / "tty").is_dir():
            return f"/dev/{usb_device.tty_name(interface)}"
    pytest.fail("no serial port for the management interface")


def smpmgr_command(port: str, *arguments: str) -> list[str]:
    """Command line of smpmgr on the management port, with the plugin of the badge groups."""
    if shutil.which(SMPMGR) is None:
        unavailable("smpmgr is not installed (development image)")
    return [
        SMPMGR,
        "--port",
        port,
        "--timeout",
        str(SMPMGR_RESPONSE_TIMEOUT),
        f"--plugin-path={SMPMGR_PLUGIN_DIRECTORY}",
        *arguments,
    ]


def smpmgr(
    port: str, *arguments: str, standard_input: str | None = None
) -> subprocess.CompletedProcess:
    """Run smpmgr on the management port, with the plugin of the badge groups.

    standard_input is written to its standard input, in UTF-8 whatever the locale: a password
    goes there, never in the arguments.
    """
    return subprocess.run(
        smpmgr_command(port, *arguments),
        input=standard_input,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=SMPMGR_ENVIRONMENT,
        timeout=SMPMGR_PROCESS_TIMEOUT,
        check=False,
    )


@pytest.fixture(scope="session")
def management(management_port):
    """smpmgr on the management port: management("os", "echo", "hello") runs it, and
    management("tessera", "password", "write", "0", "--stdin", standard_input="...") writes to its
    standard input."""

    def run(*arguments: str, standard_input: str | None = None) -> subprocess.CompletedProcess:
        return smpmgr(management_port, *arguments, standard_input=standard_input)

    return run


@pytest.fixture
def management_in_background(management_port):
    """smpmgr on the management port, started without waiting for it, for a command that waits
    for the user: management_in_background("tessera", "upload-window", "open") returns the
    process, ended at the end of the test if it still runs."""
    processes: list[subprocess.Popen] = []

    def start(*arguments: str) -> subprocess.Popen:
        process = subprocess.Popen(
            smpmgr_command(management_port, *arguments),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            env=SMPMGR_ENVIRONMENT,
        )
        processes.append(process)
        return process

    yield start
    for process in processes:
        if process.poll() is None:
            process.kill()
            process.wait()


@pytest.fixture
def management_reset(management, usb_device):
    """Reset the device with smpmgr, then detach it: returns the smpmgr process.

    A reboot ends the firmware process, and with it the USB/IP connection without closing it.
    Linux keeps the device attached, and closing its port then blocks in the kernel until the
    device is detached. smpmgr has closed the port when it ends, before the reboot
    (CONFIG_TESSERA_USB_TRANSPORT_MANAGEMENT_REQUEST_DELAY_MS in app/usbip.conf), and the device
    is detached right after, so that nothing waits on it.
    """

    def reset() -> subprocess.CompletedProcess:
        try:
            return management("os", "reset")
        finally:
            usb_device.detach()

    return reset
