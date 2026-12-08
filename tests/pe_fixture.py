"""A minimal Windows program for tests that need a harmless PE: one kilobyte, assembled here.

It imports a single function, ``kernel32.dll!ExitProcess``, and calls it with exit code 0. Nothing
in it depends on a compiler or on a sample file, so the Docker smoke test can upload it to a fresh
deployment and see the Windows emulation of the shipped image work end to end.
"""

from __future__ import annotations

import struct

IMAGE_BASE = 0x140000000
FILE_ALIGNMENT = 0x200
SECTION_ALIGNMENT = 0x1000
TEXT_RVA, IDATA_RVA = 0x1000, 0x2000


def build_pe() -> bytes:
    """PE32+ console program: ``ExitProcess(0)``."""
    iat_rva, import_rva, ilt_rva, name_rva, hint_rva = (IDATA_RVA + offset for offset in (0x00, 0x10, 0x30, 0x50, 0x60))

    # sub rsp, 28h / xor ecx, ecx / call [ExitProcess] / ret
    code = bytes.fromhex("48 83 ec 28 31 c9 ff 15") + struct.pack("<i", iat_rva - (TEXT_RVA + 12)) + b"\xc3"
    idata = bytearray(FILE_ALIGNMENT)
    idata[0x00:0x10] = struct.pack("<QQ", hint_rva, 0)  # IAT
    idata[0x10:0x38] = struct.pack("<IIIII", ilt_rva, 0, 0, name_rva, iat_rva) + bytes(20)  # descriptor + end of list
    idata[0x30:0x40] = struct.pack("<QQ", hint_rva, 0)  # lookup table
    idata[0x50:0x5D] = b"kernel32.dll\0"
    idata[0x60:0x6E] = struct.pack("<H", 0) + b"ExitProcess\0"  # hint 0, name

    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 240, 0x0022)  # x64, 2 sections, executable, large address aware
    optional = struct.pack(
        "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
        0x20B, 14, 0,  # PE32+, linker version
        FILE_ALIGNMENT, FILE_ALIGNMENT, 0,  # size of code, initialised and uninitialised data
        TEXT_RVA, TEXT_RVA,  # entry point, base of code
        IMAGE_BASE, SECTION_ALIGNMENT, FILE_ALIGNMENT,
        6, 0, 1, 0, 6, 0,  # operating system, image and subsystem version
        0, IDATA_RVA + SECTION_ALIGNMENT, FILE_ALIGNMENT, 0,  # Win32 version, size of image, size of headers, checksum
        3, 0x0100,  # console subsystem, NX compatible
        0x100000, 0x1000, 0x100000, 0x1000,  # stack and heap: reserve, commit
        0, 16,  # loader flags, number of data directories
    )
    directories = [(0, 0)] * 16
    directories[1] = (import_rva, 0x28)  # import table

    def section(name: bytes, rva: int, size: int, offset: int, characteristics: int) -> bytes:
        return struct.pack("<8sIIIIIIHHI", name, size, rva, FILE_ALIGNMENT, offset, 0, 0, 0, 0, characteristics)

    sections = section(b".text", TEXT_RVA, len(code), FILE_ALIGNMENT, 0x60000020) + section(b".idata", IDATA_RVA, len(idata), 2 * FILE_ALIGNMENT, 0xC0000040)
    headers = dos + b"PE\0\0" + coff + optional + b"".join(struct.pack("<II", *entry) for entry in directories) + sections
    return headers.ljust(FILE_ALIGNMENT, b"\0") + code.ljust(FILE_ALIGNMENT, b"\0") + bytes(idata)
