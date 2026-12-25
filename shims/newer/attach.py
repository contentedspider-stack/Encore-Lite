#!/usr/bin/env python3
"""attach.py <library> <output>: make a built EncoreApps16.dylib re-export Encore26.dylib from its own folder."""
import struct
import subprocess
import sys
from pathlib import Path

source, output = map(Path, sys.argv[1:3])
data = bytearray(source.read_bytes())
if struct.unpack_from('<II', data) != (0xfeedfacf, 0x100000c):
    sys.exit('not a thin arm64 library')
name = b'@loader_path/Encore26.dylib\0'
count, size = struct.unpack_from('<II', data, 16)
at, first = 32, len(data)
for _ in range(count):
    command, length = struct.unpack_from('<II', data, at)
    if command == 0x19:
        for k in range(struct.unpack_from('<I', data, at + 64)[0]):
            offset, = struct.unpack_from('<I', data, at + 72 + 80 * k + 48)
            first = min(first, offset or first)
    if command in (0xc, 0x8000001f, 0x80000018) and name[:-1] in data[at:at + length]:
        sys.exit('has it already')
    at += length
block = struct.pack('<IIIIII', 0x8000001f, (24 + len(name) + 7) & ~7, 24, 2, 0x10000, 0x10000) + name
block = block.ljust((len(block) + 7) & ~7, b'\0')
if at + len(block) > first or any(data[at:at + len(block)]):
    sys.exit('no room in the header')
data[at:at + len(block)] = block
struct.pack_into('<II', data, 16, count + 1, size + len(block))
output.write_bytes(data)
output.chmod(0o755)
subprocess.run(['ldid', '-S', '-Cadhoc', str(output)], check=True)
