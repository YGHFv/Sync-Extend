#!/usr/bin/env python3
"""Inspect a Linux package input without executing it or reading its payload."""

import argparse
import os
import stat
import struct
import sys


class InvalidElf(ValueError):
    pass


def verify(stream, target):
    length = os.fstat(stream.fileno()).st_size

    def read(offset, size):
        if offset > length or size > length - offset:
            raise InvalidElf("ELF structure extends outside the input file")
        stream.seek(offset)
        data = stream.read(size)
        if len(data) != size:
            raise InvalidElf("ELF input changed or was truncated during inspection")
        return data

    header = read(0, 64)
    if (
        header[:7] != b"\x7fELF\x02\x01\x01"
        or header[7] not in (0, 3)
        or header[8] != 0
    ):
        raise InvalidElf("64-bit little-endian Linux ELF header required")
    (
        kind, machine, version, entry, programs, _sections, flags, header_size,
        program_size, program_count, _section_size, _section_count, _names,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", header, 16)
    expected_machine = {"x86_64": 62, "aarch64": 183}[target]
    if machine != expected_machine:
        raise InvalidElf("ELF machine differs from the explicit target")
    if (
        kind not in (2, 3) or version != 1 or flags != 0 or entry == 0
        or header_size != 64 or program_size != 56
        or not 1 <= program_count <= 4096 or programs < 64
    ):
        raise InvalidElf("valid executable ELF64 program table required")
    table = read(programs, program_count * program_size)
    interpreters = []
    executable_entry = False
    dynamic_count = 0
    note_bytes = 0
    for ordinal in range(program_count):
        segment, permissions, offset, address, _, size, memory_size, _ = (
            struct.unpack_from("<IIQQQQQQ", table, ordinal * program_size)
        )
        if offset > length or size > length - offset:
            raise InvalidElf("ELF segment extends outside the input file")
        if segment == 1:
            if size > memory_size or memory_size > (2**64 - 1) - address:
                raise InvalidElf("invalid ELF load segment size")
            if permissions & 1 and entry >= address and entry - address < size:
                executable_entry = True
        elif segment == 2:
            dynamic_count += 1
            if size < 16 or size % 16:
                raise InvalidElf("invalid ELF dynamic segment")
        elif segment == 3:
            if not 2 <= size <= 256:
                raise InvalidElf("bounded ELF interpreter required")
            data = read(offset, size)
            if data[-1] != 0 or any(byte < 0x21 or byte > 0x7e for byte in data[:-1]):
                raise InvalidElf("ELF interpreter must be one terminated ASCII path")
            interpreters.append(data[:-1].decode("ascii"))
        elif segment == 4:
            note_bytes += size
            if note_bytes > 1048576:
                raise InvalidElf("ELF note budget exceeded")
            notes = read(offset, size)
            cursor = 0
            while cursor < size:
                if size - cursor < 12:
                    raise InvalidElf("truncated ELF note header")
                name_size, description_size, note_type = struct.unpack_from("<III", notes, cursor)
                cursor += 12
                padded_name = (name_size + 3) & ~3
                padded_description = (description_size + 3) & ~3
                if padded_name > size - cursor:
                    raise InvalidElf("truncated ELF note name")
                name = notes[cursor:cursor + name_size].rstrip(b"\0")
                cursor += padded_name
                if padded_description > size - cursor:
                    raise InvalidElf("truncated ELF note description")
                if name == b"Android":
                    raise InvalidElf("Android ELF is not a Linux GNU/musl package input")
                if name == b"GNU" and note_type == 1:
                    if description_size != 16:
                        raise InvalidElf("invalid GNU ABI tag")
                    if struct.unpack_from("<I", notes, cursor)[0] != 0:
                        raise InvalidElf("GNU ABI tag must identify Linux")
                cursor += padded_description
    allowed = {
        "x86_64": ("/lib64/ld-linux-x86-64.so.2", "/lib/ld-musl-x86_64.so.1"),
        "aarch64": ("/lib/ld-linux-aarch64.so.1", "/lib/ld-musl-aarch64.so.1"),
    }[target]
    if (
        not executable_entry or dynamic_count != 1 or len(interpreters) != 1
        or interpreters[0] not in allowed
    ):
        raise InvalidElf(
            "executable Linux GNU/musl ELF with one architecture-matched dynamic "
            "interpreter required; static and Android inputs are unsupported"
        )
    return interpreters[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=("x86_64", "aarch64"))
    parser.add_argument("binary")
    args = parser.parse_args()
    try:
        before = os.lstat(args.binary)
        if not stat.S_ISREG(before.st_mode):
            raise InvalidElf("input must be a regular non-symlink file")
        with open(args.binary, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                raise InvalidElf("input changed while being opened")
            interpreter = verify(stream, args.target)
            after = os.fstat(stream.fileno())
            if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns
            ):
                raise InvalidElf("input changed during inspection")
        print(interpreter)
    except (OSError, InvalidElf) as error:
        print(f"Linux ELF: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
