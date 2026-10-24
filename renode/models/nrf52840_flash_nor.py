# Copyright (c) 2026 Antonio Morales
#
# SPDX-License-Identifier: Apache-2.0
#
# nRF52840 flash model for a data partition, for Renode (Python peripheral, IronPython 2.7).
#
# Renode maps the flash as plain memory, where a write stores its value. On the chip a write can
# only clear bits: the result is the old content AND the written value, and only an erase sets
# bits back to 1. b0 relies on it: it revokes a key by writing 0xFFFF0000 over its valid token,
# and writes its monotonic counters as halfwords inside words whose other half is 0xFFFF.
#
# The CPU cannot execute from this model, so it serves the data partitions only. Registered as
# <name> over a partition, it keeps the content in the memory <name>_storage (tessera.repl):
# - reads, of 1, 2 or 4 bytes, return the stored content
# - writes store the old content AND the written value
# The NVMC model erases the storage memory directly, and flash_state.py saves and loads it.
#
# Not modelled: writes are accepted whatever the NVMC CONFIG is, and a word can be written any
# number of times (the chip allows two writes per word between erases).

READS = {1: "ReadByte", 2: "ReadWord", 4: "ReadDoubleWord"}
WRITES = {1: "WriteByte", 2: "WriteWord", 4: "WriteDoubleWord"}


def read(offset, length):
    return getattr(storage, READS[length])(offset)


def write(offset, length, value):
    getattr(storage, WRITES[length])(offset, read(offset, length) & value)


if request.IsInit:
    machine = self.GetMachine()
    storage = machine["sysbus." + machine.GetLocalName(self) + "_storage"]
elif request.IsRead:
    request.Value = read(request.Offset, request.Length)
elif request.IsWrite:
    write(request.Offset, request.Length, request.Value)
