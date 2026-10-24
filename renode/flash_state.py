# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# Renode monitor commands that keep the non-volatile memories of the emulated nRF52840 in files,
# so their content survives between Renode sessions as it does on a real chip (IronPython 2.7).
#
#   flash_state_load <directory>   load each memory from its file; a missing file means the
#                                  memory is erased (all bytes 0xFF), as on a new chip
#   flash_state_save <directory>   write each memory to its file, creating the directory
#   flash_erase <address> <size>   erase the flash pages of the range, as a programmer does
#                                  before it writes them
#
# Loaded with `include @flash_state.py`. Every function named mc_<name> becomes the monitor
# command <name>.

import clr
from System import Array, Byte
from System.IO import Directory, File, Path

ERASED_BYTE = 0xFF
FLASH_SIZE = 0x100000
PAGE_SIZE = 0x1000

# The flash is split into memories (tessera.repl, tessera_boot_chain.repl): plain memory for the
# code partitions and the storage of the flash model of the data partitions. flash.bin holds the
# whole flash. (address, peripheral) of each memory, where the platform has it.
FLASH_MEMORIES = (
    (0x00000, "sysbus.flash"),
    (0x07000, "sysbus.flash_provision_storage"),
    (0x08000, "sysbus.flash_images"),
    (0xF8000, "sysbus.flash_settings_storage"),
)
FLASH_FILE = "flash.bin"
UICR_FILE = "uicr.bin"
UICR = "sysbus.uicr"


def flash_memories(machine):
    """(address, size, memory) of each part of the flash of this platform."""
    memories = []
    for address, name in FLASH_MEMORIES:
        try:
            memory = machine[name]
        except Exception:
            continue
        memories.append((address, int(memory.Size), memory))
    return memories


def read_file(path, size):
    """Content of the file, or None (memory erased) when there is no file."""
    if not File.Exists(path):
        return None
    content = File.ReadAllBytes(path)
    if content.Length != size:
        raise Exception("%s holds %d bytes, the memory has %d" % (path, content.Length, size))
    return content


def mc_flash_state_load(directory):
    machine = self.Machine
    flash_path = Path.Combine(str(directory), FLASH_FILE)
    content = read_file(flash_path, FLASH_SIZE)
    for address, size, memory in flash_memories(machine):
        if content is None:
            memory.SetRange(0, size, ERASED_BYTE)
        else:
            memory.WriteBytes(0, content, address, size)
    print "flash: %s" % ("erased (no %s)" % flash_path if content is None else
                         "loaded from %s" % flash_path)
    uicr = machine[UICR]
    uicr_path = Path.Combine(str(directory), UICR_FILE)
    content = read_file(uicr_path, int(uicr.Size))
    if content is None:
        uicr.SetRange(0, uicr.Size, ERASED_BYTE)
    else:
        uicr.WriteBytes(0, content)
    print "uicr: %s" % ("erased (no %s)" % uicr_path if content is None else
                        "loaded from %s" % uicr_path)


def mc_flash_state_save(directory):
    machine = self.Machine
    Directory.CreateDirectory(str(directory))
    content = Array.CreateInstance(Byte, FLASH_SIZE)
    for address, size, memory in flash_memories(machine):
        Array.Copy(memory.ReadBytes(0, size), 0, content, address, size)
    File.WriteAllBytes(Path.Combine(str(directory), FLASH_FILE), content)
    uicr = machine[UICR]
    File.WriteAllBytes(Path.Combine(str(directory), UICR_FILE), uicr.ReadBytes(0, int(uicr.Size)))


def mc_flash_erase(address, size):
    memories = flash_memories(self.Machine)
    first = int(str(address), 0)
    end = first + int(str(size), 0)
    page = first - first % PAGE_SIZE
    while page < end:
        for start, length, memory in memories:
            if start <= page < start + length:
                memory.SetRange(page - start, PAGE_SIZE, ERASED_BYTE)
        page += PAGE_SIZE
