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
#
# Loaded with `include @flash_state.py`. Every function named mc_<name> becomes the monitor
# command <name>.

import clr
from System.IO import Directory, File, Path

ERASED_BYTE = 0xFF

# File name and peripheral of each non-volatile memory
NON_VOLATILE_MEMORIES = (
    ("flash.bin", "sysbus.flash"),
    ("uicr.bin", "sysbus.uicr"),
)


def mc_flash_state_load(directory):
    machine = self.Machine
    for file_name, peripheral in NON_VOLATILE_MEMORIES:
        memory = machine[peripheral]
        path = Path.Combine(str(directory), file_name)
        if not File.Exists(path):
            memory.SetRange(0, memory.Size, ERASED_BYTE)
            print "%s: erased (no %s)" % (peripheral, path)
            continue
        content = File.ReadAllBytes(path)
        if content.Length != memory.Size:
            raise Exception("%s holds %d bytes, %s has %d" % (path, content.Length, peripheral,
                                                              memory.Size))
        memory.WriteBytes(0, content)
        print "%s: loaded from %s" % (peripheral, path)


def mc_flash_state_save(directory):
    machine = self.Machine
    Directory.CreateDirectory(str(directory))
    for file_name, peripheral in NON_VOLATILE_MEMORIES:
        memory = machine[peripheral]
        path = Path.Combine(str(directory), file_name)
        File.WriteAllBytes(path, memory.ReadBytes(0, int(memory.Size)))
