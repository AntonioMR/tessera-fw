# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0

"""Tests of scripts/report_footprint.py."""

import json
import struct
from types import SimpleNamespace

import pytest

FLASH_BASE = 0x0
SRAM_BASE = 0x20000000
SRAM_SIZE = 0x40000

PROGRAM_TYPE_LOAD = 1
PROGRAM_TYPE_NOTE = 4
SECTION_TYPE_PROGBITS = 1
SECTION_TYPE_STRTAB = 3
SECTION_TYPE_NOBITS = 8
SECTION_FLAG_ALLOC = 0x2


def build_elf(segments=(), sections=()):
    """A little-endian ELF32 file.

    segments: (type, physical address, file size); sections: (name, flags, address, size).
    Only the headers are written: the reader never looks at the contents.
    """
    names = b"\0.shstrtab\0" + b"".join(name.encode() + b"\0" for name, *_ in sections)
    header_size, program_entry_size, section_entry_size = 52, 32, 40
    program_offset = header_size
    names_offset = program_offset + len(segments) * program_entry_size
    section_offset = names_offset + len(names)

    header = bytearray(header_size)
    header[:6] = b"\x7fELF\x01\x01"
    # Sections: the null section, the given ones, then the names table.
    struct.pack_into(
        "<IIIHHHHHH",
        header,
        28,
        program_offset,
        section_offset,
        0,
        header_size,
        program_entry_size,
        len(segments),
        section_entry_size,
        len(sections) + 2,
        len(sections) + 1,
    )

    programs = b"".join(
        struct.pack("<IIIIIIII", kind, 0, address, address, size, size, 0, 4)
        for kind, address, size in segments
    )
    section_headers = bytes(section_entry_size)
    name_index = len(b"\0.shstrtab\0")
    for name, flags, address, size in sections:
        kind = SECTION_TYPE_NOBITS if name.startswith(".bss") else SECTION_TYPE_PROGBITS
        section_headers += struct.pack(
            "<IIIIIIIIII", name_index, kind, flags, address, 0, size, 0, 0, 4, 0
        )
        name_index += len(name) + 1
    section_headers += struct.pack(
        "<IIIIIIIIII", 1, SECTION_TYPE_STRTAB, 0, 0, names_offset, len(names), 0, 0, 1, 0
    )
    return bytes(header) + programs + names + section_headers


def write_file(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


def devicetree_node(name, labels, address, size, parent=None):
    return SimpleNamespace(
        name=name, labels=labels, regs=[SimpleNamespace(addr=address, size=size)], parent=parent
    )


def fake_devicetree(partition_address, partition_size, flash_base=FLASH_BASE, label="slot0"):
    """Devicetree with flash -> partitions -> code partition, and the SRAM."""
    flash = devicetree_node("flash@0", ["flash0"], flash_base, 0x100000)
    partitions = SimpleNamespace(name="partitions", parent=flash)
    chosen = {
        "zephyr,code-partition": devicetree_node(
            f"partition@{partition_address:x}",
            [label],
            partition_address,
            partition_size,
            partitions,
        ),
        "zephyr,sram": devicetree_node("memory@20000000", ["sram0"], SRAM_BASE, SRAM_SIZE),
    }
    return SimpleNamespace(chosen_node=chosen.get)


def write_image(directory, elf, rom_end_offset=0):
    write_file(directory / "zephyr" / "zephyr.elf", elf)
    write_file(
        directory / "zephyr" / ".config",
        f'CONFIG_ROM_END_OFFSET={rom_end_offset:#x}\nCONFIG_BOARD="tessera"\n',
    )


# ── ELF reader ───────────────────────────────────────────────────────────────────────────────


def test_read_elf_returns_loadable_segments_and_allocated_sections(footprint, tmp_path):
    elf = build_elf(
        segments=[
            (PROGRAM_TYPE_LOAD, 0x30000, 0x1000),
            (PROGRAM_TYPE_LOAD, 0x31000, 0x200),
            (PROGRAM_TYPE_NOTE, 0x40000, 0x10),
            (PROGRAM_TYPE_LOAD, 0x20000000, 0),
        ],
        sections=[
            ("text", SECTION_FLAG_ALLOC, 0x30000, 0x1000),
            (".bss", SECTION_FLAG_ALLOC, 0x20000100, 0x80),
            (".comment", 0, 0, 0x40),
            ("noinit", SECTION_FLAG_ALLOC, 0x20000200, 0),
        ],
    )
    path = write_file(tmp_path / "zephyr.elf", elf)

    segments, sections = footprint.read_elf(path)

    assert segments == [
        footprint.Segment(0x30000, 0x1000),
        footprint.Segment(0x31000, 0x200),
    ]
    assert sections == [
        footprint.Section("text", 0x30000, 0x1000),
        footprint.Section(".bss", 0x20000100, 0x80),
    ]


@pytest.mark.parametrize(
    "content, message",
    [
        (b"not an elf file" * 4, "not an ELF file"),
        (b"\x7fELF\x02\x01" + bytes(58), "not a little-endian ELF32 file"),
        (b"\x7fELF\x01\x02" + bytes(58), "not a little-endian ELF32 file"),
        (build_elf(segments=[(PROGRAM_TYPE_LOAD, 0, 4)])[:60], "malformed"),
    ],
)
def test_read_elf_rejects_other_files(footprint, tmp_path, content, message):
    path = write_file(tmp_path / "zephyr.elf", content)
    with pytest.raises(footprint.FootprintError, match=message):
        footprint.read_elf(path)


# ── Usage ────────────────────────────────────────────────────────────────────────────────────


def test_flash_usage_counts_from_partition_start_plus_reserved_end(footprint):
    partition = footprint.Region("slot0", 0x30000, 0x10000)
    segments = [
        footprint.Segment(0x30200, 0x1000),
        footprint.Segment(0x31200, 0x100),
        # Initialised data of another region is not in the partition
        footprint.Segment(0x20000000, 0x40),
    ]

    usage = footprint.flash_usage(segments, partition, reserved_end=0x800)

    assert usage.used == 0x1300 + 0x800
    assert usage.total == 0x10000


def test_flash_usage_without_segment_in_partition_is_an_error(footprint):
    partition = footprint.Region("slot0", 0x30000, 0x10000)
    with pytest.raises(footprint.FootprintError, match="slot0"):
        footprint.flash_usage([footprint.Segment(0x0, 0x100)], partition, reserved_end=0)


def test_ram_usage_counts_up_to_last_section_in_sram(footprint):
    sram = footprint.Region("sram0", SRAM_BASE, SRAM_SIZE)
    sections = [
        footprint.Section("datas", SRAM_BASE, 0x100),
        footprint.Section("noinit", SRAM_BASE + 0x400, 0x200),
        footprint.Section("text", 0x30000, 0x5000),
    ]

    usage = footprint.ram_usage(sections, sram)

    assert usage.used == 0x600
    assert usage.percent == pytest.approx(100.0 * 0x600 / SRAM_SIZE)


def test_ram_usage_without_sections_is_zero(footprint):
    sram = footprint.Region("sram0", SRAM_BASE, SRAM_SIZE)
    assert footprint.ram_usage([], sram).used == 0


# ── Devicetree and build directories ─────────────────────────────────────────────────────────


def test_memory_regions_place_partition_in_flash_device(footprint):
    devicetree = fake_devicetree(0x8000, 0x14000, flash_base=0x10000000, label="s0_partition")

    partition, sram = footprint.memory_regions(devicetree)

    assert partition == footprint.Region("s0_partition", 0x10008000, 0x14000)
    assert sram == footprint.Region("sram0", SRAM_BASE, SRAM_SIZE)


def test_memory_regions_without_code_partition_is_none(footprint):
    sram = devicetree_node("memory@20000000", ["sram0"], SRAM_BASE, SRAM_SIZE)
    devicetree = SimpleNamespace(chosen_node={"zephyr,sram": sram}.get)
    assert footprint.memory_regions(devicetree) is None


def test_image_directories_follow_domains(footprint, tmp_path):
    write_file(
        tmp_path / "domains.yaml",
        "default: app\n"
        "build_dir: /elsewhere/build\n"
        "domains:\n"
        "  - name: app\n    build_dir: /elsewhere/build/app\n"
        "  - name: mcuboot\n    build_dir: /elsewhere/build/mcuboot\n",
    )
    assert footprint.image_directories(tmp_path) == [
        ("app", tmp_path / "app"),
        ("mcuboot", tmp_path / "mcuboot"),
    ]


def test_image_directories_without_domains_is_the_build(footprint, tmp_path):
    assert footprint.image_directories(tmp_path) == [(tmp_path.name, tmp_path)]


def test_zephyr_base_from_cmake_cache(footprint, tmp_path, monkeypatch):
    monkeypatch.delenv("ZEPHYR_BASE", raising=False)
    write_file(tmp_path / "CMakeCache.txt", "BOARD:STRING=x\nZEPHYR_BASE:PATH=/ws/zephyr\n")
    assert str(footprint.zephyr_base(tmp_path)) == "/ws/zephyr"


def test_zephyr_base_from_environment(footprint, tmp_path, monkeypatch):
    monkeypatch.setenv("ZEPHYR_BASE", "/env/zephyr")
    assert str(footprint.zephyr_base(tmp_path)) == "/env/zephyr"


# ── Whole report ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def sysbuild_build(footprint, tmp_path, monkeypatch):
    """A sysbuild build: app in slot0 (with trailer), b0 nearly full, provisioning data."""
    build = tmp_path / "tessera"
    write_file(
        build / "domains.yaml",
        "domains:\n  - name: app\n  - name: b0\n  - name: app_provision\n",
    )
    write_image(
        build / "app",
        build_elf(
            segments=[(PROGRAM_TYPE_LOAD, 0x30200, 0x7E00)],
            sections=[("datas", SECTION_FLAG_ALLOC, SRAM_BASE, 0x1000)],
        ),
        rom_end_offset=0x2000,
    )
    write_image(
        build / "b0",
        build_elf(
            segments=[(PROGRAM_TYPE_LOAD, 0x0, 0x6800)],
            sections=[("datas", SECTION_FLAG_ALLOC, SRAM_BASE, 0x800)],
        ),
    )
    (build / "app_provision").mkdir()
    devicetrees = {
        build / "app": fake_devicetree(0x30000, 0x10000, label="slot0_partition"),
        build / "b0": fake_devicetree(0x0, 0x7000, label="b0_partition"),
    }
    monkeypatch.setattr(footprint, "load_devicetree", devicetrees.__getitem__)
    return build


def test_collect_measures_every_image_with_a_partition(footprint, sysbuild_build):
    footprints, skipped = footprint.collect([sysbuild_build])

    assert [(item.image, item.partition.name) for item in footprints] == [
        ("app", "slot0_partition"),
        ("b0", "b0_partition"),
    ]
    app, b0 = footprints
    assert app.flash == footprint.Usage(0x8000 + 0x2000, 0x10000)
    assert app.ram == footprint.Usage(0x1000, SRAM_SIZE)
    assert b0.flash == footprint.Usage(0x6800, 0x7000)
    assert skipped == ["tessera/app_provision"]


def test_warnings_at_or_above_threshold(footprint, sysbuild_build):
    footprints, _ = footprint.collect([sysbuild_build])

    warnings = footprint.warnings_for(footprints, warn_percent=90)

    assert warnings == ["tessera/b0: flash 92.9 % used (26624 of 28672 B)"]
    assert footprint.warnings_for(footprints, warn_percent=95) == []


def test_main_writes_markdown_and_json(footprint, sysbuild_build, tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    output = tmp_path / "out"

    status = footprint.main([str(sysbuild_build), "--output-dir", str(output), "--revision", "abc"])

    assert status == 0
    markdown = (output / "footprint.md").read_text(encoding="utf-8")
    assert "## Footprint (abc)" in markdown
    assert "| b0 | b0_partition | 0x0 | 26624 / 28672 B (92.9 %) ⚠ |" in markdown
    assert "Not measured (no image or no code partition): tessera/app_provision" in markdown
    report = json.loads((output / "footprint.json").read_text(encoding="utf-8"))
    assert report["revision"] == "abc"
    assert report["images"][0]["partition"] == {
        "name": "slot0_partition",
        "address": 0x30000,
        "size": 0x10000,
    }
    assert report["images"][0]["flash"] == {"used": 0xA000, "total": 0x10000, "percent": 62.5}
    assert "warning: tessera/b0: flash 92.9 % used" in capsys.readouterr().err


def test_main_without_build_directory_fails(footprint, tmp_path, capsys):
    status = footprint.main([str(tmp_path / "missing"), "--output-dir", str(tmp_path / "out")])

    assert status == 1
    assert "no build directory" in capsys.readouterr().err


def test_warnings_are_annotations_in_github_actions(
    footprint, sysbuild_build, tmp_path, capsys, monkeypatch
):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")

    footprint.main([str(sysbuild_build), "--output-dir", str(tmp_path / "out")])

    assert "::warning::tessera/b0: flash 92.9 % used" in capsys.readouterr().err


def test_markdown_has_one_table_per_build_highest_address_first(footprint):
    def image(build, name, address):
        return footprint.ImageFootprint(
            build=build,
            image=name,
            partition=footprint.Region(f"{name}_partition", address, 0x1000),
            flash=footprint.Usage(0x100, 0x1000),
            ram=footprint.Usage(0x100, SRAM_SIZE),
        )

    footprints = [
        image("tessera", "app", 0x30000),
        image("tessera", "mcuboot", 0x8000),
        image("tessera", "b0", 0x0),
        image("tessera", "mcuboot_s1_variant", 0x1C000),
        image("tessera-release", "b0", 0x0),
        image("tessera-release", "app", 0x30000),
    ]

    markdown = footprint.report_markdown(footprints, [], warn_percent=90, revision=None)

    sections = markdown.split("### ")[1:]
    assert [section.splitlines()[0] for section in sections] == ["tessera", "tessera-release"]
    images = [
        [line.split(" | ")[0].lstrip("| ") for line in section.splitlines()[4:] if line]
        for section in sections
    ]
    assert images[0] == ["app", "mcuboot_s1_variant", "mcuboot", "b0"]
    assert images[1][:2] == ["app", "b0"]
