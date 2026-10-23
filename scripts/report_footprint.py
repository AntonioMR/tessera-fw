#!/usr/bin/env python3
# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Report the flash and RAM usage of every image of a build against the flash layout.

Input: one or more build directories. A sysbuild build (with domains.yaml) gives one image per
domain (application, MCUboot, b0, ...); any other build directory is one image. An image without
zephyr/zephyr.elf (provisioning data) or without a zephyr,code-partition (native_sim) is skipped.

For every image:

- partition: the zephyr,code-partition chosen in the devicetree of the image (zephyr/edt.pickle),
  which is the real layout, including the partitions the SDK assigns with its own overlays
- flash used: from the start of the partition to the end of the loadable segments of zephyr.elf,
  plus CONFIG_ROM_END_OFFSET; the MCUboot header (CONFIG_ROM_START_OFFSET) and the space reserved
  for the image trailer count as used
- RAM used: from the start of zephyr,sram to the end of the allocated sections inside it

The signature TLVs are not counted: imgtool already fails the build when the signed image does
not fit in its slot. The report is informative: the exit status is 1 only on an input error.
A usage at or above --warn-percent is printed as a warning (a workflow command in GitHub Actions).

Writes footprint.md and footprint.json to the output directory.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pickle
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

import yaml

MARKDOWN_FILE = "footprint.md"
JSON_FILE = "footprint.json"
DEFAULT_WARN_PERCENT = 90.0

# ELF32 constants
ELF_MAGIC = b"\x7fELF"
ELF_CLASS_32 = 1
ELF_DATA_LITTLE_ENDIAN = 1
PROGRAM_TYPE_LOAD = 1
SECTION_FLAG_ALLOC = 0x2


class FootprintError(Exception):
    """Invalid input."""


@dataclass
class Region:
    name: str
    address: int
    size: int

    @property
    def end(self) -> int:
        return self.address + self.size

    def contains(self, address: int) -> bool:
        return self.address <= address < self.end


@dataclass
class Segment:
    """Loadable content of the ELF file at its load address."""

    address: int
    size: int


@dataclass
class Section:
    """Allocated section of the ELF file at its run-time address."""

    name: str
    address: int
    size: int


@dataclass
class Usage:
    used: int
    total: int

    @property
    def percent(self) -> float:
        return 100.0 * self.used / self.total

    def to_json(self) -> dict:
        return {"used": self.used, "total": self.total, "percent": round(self.percent, 2)}


@dataclass
class ImageFootprint:
    build: str
    image: str
    partition: Region
    flash: Usage
    ram: Usage


# ── ELF ──────────────────────────────────────────────────────────────────────────────────────


def read_elf(path: Path) -> tuple[list[Segment], list[Section]]:
    """The loadable segments and the allocated sections of a little-endian ELF32 file."""
    try:
        data = path.read_bytes()
    except OSError as error:
        raise FootprintError(f"cannot read {path}: {error}") from error

    if len(data) < 52 or data[:4] != ELF_MAGIC:
        raise FootprintError(f"{path}: not an ELF file")
    if data[4] != ELF_CLASS_32 or data[5] != ELF_DATA_LITTLE_ENDIAN:
        raise FootprintError(f"{path}: not a little-endian ELF32 file")

    (
        program_offset,
        section_offset,
        program_entry_size,
        program_count,
        section_entry_size,
        section_count,
        names_index,
    ) = struct.unpack_from("<28xII6xHHHHH", data)

    try:
        segments = []
        for index in range(program_count):
            program_type, _, _, physical_address, file_size = struct.unpack_from(
                "<IIIII", data, program_offset + index * program_entry_size
            )
            if program_type == PROGRAM_TYPE_LOAD and file_size > 0:
                segments.append(Segment(physical_address, file_size))

        headers = [
            struct.unpack_from("<IIIIII", data, section_offset + index * section_entry_size)
            for index in range(section_count)
        ]
        names_offset = headers[names_index][4] if section_count else 0
        sections = []
        for name_index, _, flags, address, _, size in headers:
            if flags & SECTION_FLAG_ALLOC and size > 0:
                name_end = data.index(b"\0", names_offset + name_index)
                name = data[names_offset + name_index : name_end].decode("ascii", "replace")
                sections.append(Section(name, address, size))
    except (struct.error, IndexError, ValueError) as error:
        raise FootprintError(f"{path}: truncated or malformed ELF file") from error

    return segments, sections


# ── Build directories ────────────────────────────────────────────────────────────────────────


def image_directories(build_directory: Path) -> list[tuple[str, Path]]:
    """(name, directory) of every image of the build, in the order of domains.yaml."""
    domains_file = build_directory / "domains.yaml"
    if not domains_file.is_file():
        return [(build_directory.name, build_directory)]
    try:
        domains = yaml.safe_load(domains_file.read_text(encoding="utf-8"))["domains"]
    except (OSError, yaml.YAMLError, KeyError, TypeError) as error:
        raise FootprintError(f"cannot read {domains_file}: {error}") from error
    # The recorded build_dir is the path at build time, which may be another machine.
    return [(domain["name"], build_directory / domain["name"]) for domain in domains]


def read_configuration(image_directory: Path) -> dict[str, str]:
    """The CONFIG_ options of the image."""
    path = image_directory / "zephyr" / ".config"
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise FootprintError(f"cannot read {path}: {error}") from error
    options = {}
    for line in lines:
        if line.startswith("CONFIG_") and "=" in line:
            name, value = line.split("=", 1)
            options[name] = value.strip('"')
    return options


def zephyr_base(image_directory: Path) -> Path:
    """The Zephyr tree, from ZEPHYR_BASE or from the CMake cache of the image."""
    if os.environ.get("ZEPHYR_BASE"):
        return Path(os.environ["ZEPHYR_BASE"])
    cache = image_directory / "CMakeCache.txt"
    try:
        for line in cache.read_text(encoding="utf-8").splitlines():
            if line.startswith("ZEPHYR_BASE:"):
                return Path(line.split("=", 1)[1])
    except OSError as error:
        raise FootprintError(f"cannot read {cache}: {error}") from error
    raise FootprintError(f"no ZEPHYR_BASE: set it or build {image_directory} with west")


def load_devicetree(image_directory: Path):
    """The devicetree of the image (edtlib.EDT), unpickled with the library of Zephyr."""
    library = zephyr_base(image_directory) / "scripts" / "dts" / "python-devicetree" / "src"
    if str(library) not in sys.path:
        sys.path.insert(0, str(library))
    path = image_directory / "zephyr" / "edt.pickle"
    try:
        with path.open("rb") as file:
            return pickle.load(file)
    except (OSError, pickle.UnpicklingError, ModuleNotFoundError) as error:
        raise FootprintError(f"cannot read {path}: {error}") from error


def node_region(node) -> Region:
    """The first register block of a devicetree node, named after its first label."""
    name = node.labels[0] if node.labels else node.name
    return Region(name, node.regs[0].addr, node.regs[0].size)


def memory_regions(devicetree) -> tuple[Region, Region] | None:
    """(code partition at its absolute address, SRAM), or None without a code partition."""
    partition_node = devicetree.chosen_node("zephyr,code-partition")
    sram_node = devicetree.chosen_node("zephyr,sram")
    if partition_node is None or sram_node is None:
        return None
    partition = node_region(partition_node)
    # Partition addresses are offsets in the flash device: partition -> partitions -> flash.
    flash_device = partition_node.parent.parent
    partition.address += flash_device.regs[0].addr
    return partition, node_region(sram_node)


# ── Footprint ────────────────────────────────────────────────────────────────────────────────


def flash_usage(segments: list[Segment], partition: Region, reserved_end: int) -> Usage:
    """Partition space up to the end of the image, plus the space reserved after it."""
    inside = [segment for segment in segments if partition.contains(segment.address)]
    if not inside:
        raise FootprintError(f"no loadable segment in the partition {partition.name}")
    image_end = max(segment.address + segment.size for segment in inside)
    return Usage(image_end - partition.address + reserved_end, partition.size)


def ram_usage(sections: list[Section], sram: Region) -> Usage:
    """SRAM up to the end of the last allocated section inside it."""
    inside = [section for section in sections if sram.contains(section.address)]
    ram_end = max((section.address + section.size for section in inside), default=sram.address)
    return Usage(ram_end - sram.address, sram.size)


def image_footprint(build: str, image: str, image_directory: Path) -> ImageFootprint | None:
    """Footprint of one image, or None when the image has nothing to measure."""
    elf_path = image_directory / "zephyr" / "zephyr.elf"
    if not elf_path.is_file():
        return None
    regions = memory_regions(load_devicetree(image_directory))
    if regions is None:
        return None
    partition, sram = regions
    configuration = read_configuration(image_directory)
    reserved_end = int(configuration.get("CONFIG_ROM_END_OFFSET", "0"), 0)
    segments, sections = read_elf(elf_path)
    return ImageFootprint(
        build=build,
        image=image,
        partition=partition,
        flash=flash_usage(segments, partition, reserved_end),
        ram=ram_usage(sections, sram),
    )


def collect(build_directories: list[Path]) -> tuple[list[ImageFootprint], list[str]]:
    """The footprints of every image of the builds, and the skipped images."""
    footprints, skipped = [], []
    for build_directory in build_directories:
        if not build_directory.is_dir():
            raise FootprintError(f"no build directory {build_directory}")
        build = build_directory.name
        for image, image_directory in image_directories(build_directory):
            footprint = image_footprint(build, image, image_directory)
            if footprint is None:
                skipped.append(f"{build}/{image}")
            else:
                footprints.append(footprint)
    return footprints, skipped


def warnings_for(footprints: list[ImageFootprint], warn_percent: float) -> list[str]:
    warnings = []
    for footprint in footprints:
        for memory, usage in (("flash", footprint.flash), ("RAM", footprint.ram)):
            if usage.percent >= warn_percent:
                warnings.append(
                    f"{footprint.build}/{footprint.image}: {memory} {usage.percent:.1f} % used "
                    f"({usage.used} of {usage.total} B)"
                )
    return warnings


# ── Report ───────────────────────────────────────────────────────────────────────────────────


def format_usage(usage: Usage, warn_percent: float) -> str:
    marker = " ⚠" if usage.percent >= warn_percent else ""
    return f"{usage.used} / {usage.total} B ({usage.percent:.1f} %){marker}"


def report_markdown(
    footprints: list[ImageFootprint],
    skipped: list[str],
    warn_percent: float,
    revision: str | None,
) -> str:
    """One table per build, in the order of the builds, read like a memory map: the image at the
    highest flash address first."""
    title = "## Footprint"
    if revision:
        title += f" ({revision})"
    rows = [title]
    builds = dict.fromkeys(footprint.build for footprint in footprints)
    for build in builds:
        rows += [
            "",
            f"### {build}",
            "",
            "| Image | Partition | Offset | Flash | RAM |",
            "|-------|-----------|--------|-------|-----|",
        ]
        images = [footprint for footprint in footprints if footprint.build == build]
        for footprint in sorted(images, key=lambda item: item.partition.address, reverse=True):
            rows.append(
                f"| {footprint.image} | {footprint.partition.name} "
                f"| 0x{footprint.partition.address:x} "
                f"| {format_usage(footprint.flash, warn_percent)} "
                f"| {format_usage(footprint.ram, warn_percent)} |"
            )
    rows += [
        "",
        f"Flash counts the MCUboot header and the space reserved for the image trailer. "
        f"⚠ marks a usage of {warn_percent:g} % or more.",
    ]
    if skipped:
        rows += ["", "Not measured (no image or no code partition): " + ", ".join(skipped)]
    return "\n".join(rows) + "\n"


def report_json(footprints: list[ImageFootprint], skipped: list[str], revision: str | None) -> dict:
    return {
        "generated": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "revision": revision,
        "images": [
            {
                "build": footprint.build,
                "image": footprint.image,
                "partition": {
                    "name": footprint.partition.name,
                    "address": footprint.partition.address,
                    "size": footprint.partition.size,
                },
                "flash": footprint.flash.to_json(),
                "ram": footprint.ram.to_json(),
            }
            for footprint in footprints
        ],
        "skipped": skipped,
    }


def warning_prefix() -> str:
    """GitHub Actions shows a line with this prefix as an annotation of the run."""
    return "::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "warning: "


# ── Command line ─────────────────────────────────────────────────────────────────────────────


def parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("build_directories", type=Path, nargs="+", metavar="BUILD_DIRECTORY")
    parser.add_argument(
        "--output-dir", type=Path, required=True, help="where footprint.md and .json go"
    )
    parser.add_argument(
        "--warn-percent",
        type=float,
        default=DEFAULT_WARN_PERCENT,
        help=f"usage that is reported as a warning (default: {DEFAULT_WARN_PERCENT:g})",
    )
    parser.add_argument("--revision", help="source revision recorded in the report")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    arguments = parse_arguments(argv)
    try:
        footprints, skipped = collect(arguments.build_directories)
    except FootprintError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    markdown = report_markdown(footprints, skipped, arguments.warn_percent, arguments.revision)
    arguments.output_dir.mkdir(parents=True, exist_ok=True)
    (arguments.output_dir / MARKDOWN_FILE).write_text(markdown, encoding="utf-8")
    (arguments.output_dir / JSON_FILE).write_text(
        json.dumps(report_json(footprints, skipped, arguments.revision), indent=2) + "\n",
        encoding="utf-8",
    )
    print(markdown, end="")
    for warning in warnings_for(footprints, arguments.warn_percent):
        print(f"{warning_prefix()}{warning}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
