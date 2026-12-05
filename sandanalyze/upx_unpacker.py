"""Pure-Python Built-in UPX Unpacker (Zero External CLI Dependencies).

Supports:
  - UPX NRV2B / NRV2D / NRV2E (8-bit, LE16, LE32 bitstreams)
  - UPX LZMA (method 14) via Python's standard `lzma` module
  - x86 Call-Trick unfiltering (E8 CALL / E9 JMP relative restoration)
  - ELF / Mach-O / generic UPX block-stream (`l_info` / `p_info` / `b_info`) unpacking
  - Windows PE UPX (`UPX0`/`UPX1` + `UPX!` PackHeader) unpacking
  - Fallback Unicorn-based OEP memory dumper for modified/headerless UPX PE binaries
"""

from __future__ import annotations

import lzma
import struct
from typing import Any

# UPX Compression Method IDs
M_NRV2B_LE32 = 2
M_NRV2B_8 = 3
M_NRV2B_LE16 = 4
M_NRV2D_LE32 = 5
M_NRV2D_8 = 6
M_NRV2D_LE16 = 7
M_NRV2E_LE32 = 8
M_NRV2E_8 = 9
M_NRV2E_LE16 = 10
M_LZMA = 14

METHOD_NAMES = {
    M_NRV2B_LE32: "NRV2B_LE32",
    M_NRV2B_8: "NRV2B_8",
    M_NRV2B_LE16: "NRV2B_LE16",
    M_NRV2D_LE32: "NRV2D_LE32",
    M_NRV2D_8: "NRV2D_8",
    M_NRV2D_LE16: "NRV2D_LE16",
    M_NRV2E_LE32: "NRV2E_LE32",
    M_NRV2E_8: "NRV2E_8",
    M_NRV2E_LE16: "NRV2E_LE16",
    M_LZMA: "LZMA",
}


class _BitReader:
    """UPX NRV bitstream reader supporting 8-bit, LE16, and LE32 word modes."""

    def __init__(self, data: bytes, word_bits: int = 32) -> None:
        self.data = data
        self.pos = 0
        self.length = len(data)
        self.word_bits = word_bits
        self.bb = 0
        self.bc = 0

    def read_byte(self) -> int:
        if self.pos >= self.length:
            raise EOFError("Unexpected end of UPX compressed stream")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def getbit(self) -> int:
        if self.bc == 0:
            if self.word_bits == 32:
                if self.pos + 4 > self.length:
                    raise EOFError("Unexpected EOF reading 32-bit UPX bitword")
                self.bb = struct.unpack_from("<I", self.data, self.pos)[0]
                self.pos += 4
                self.bc = 32
            elif self.word_bits == 16:
                if self.pos + 2 > self.length:
                    raise EOFError("Unexpected EOF reading 16-bit UPX bitword")
                self.bb = struct.unpack_from("<H", self.data, self.pos)[0]
                self.pos += 2
                self.bc = 16
            else:
                self.bb = self.read_byte()
                self.bc = 8
        self.bc -= 1
        bit = (self.bb >> (self.word_bits - 1)) & 1
        self.bb = (self.bb << 1) & ((1 << self.word_bits) - 1)
        return bit


_MAX_EMULATED_IMAGE = 256 * 1024 * 1024  # upper bound for a header-declared image size


def decompress_nrv2b(src: bytes, word_bits: int = 32, max_out: int = 64 * 1024 * 1024) -> bytes:
    """Pure-Python UCL/UPX NRV2B decompressor."""
    br = _BitReader(src, word_bits)
    out = bytearray()
    last_m_off = 1

    while True:
        while br.getbit():
            out.append(br.read_byte())
            if len(out) > max_out:
                raise ValueError("NRV2B output exceeded safety limit")

        m_off = 1
        while True:
            m_off = (m_off << 1) + br.getbit()
            if br.getbit():
                break

        if m_off == 2:
            m_off = last_m_off
        else:
            m_off = (m_off - 3) * 256 + br.read_byte()
            if m_off == 0xFFFFFFFF:
                break
            m_off += 1
            last_m_off = m_off

        m_len = br.getbit()
        m_len = (m_len << 1) + br.getbit()
        if m_len == 0:
            m_len = 1
            while True:
                m_len = (m_len << 1) + br.getbit()
                if br.getbit():
                    break
            m_len += 2
        if m_off > 0xD00:
            m_len += 1

        if m_off <= 0 or m_off > len(out):
            raise ValueError(f"NRV2B invalid match offset {m_off} at out={len(out)}")

        m_pos = len(out) - m_off
        for _ in range(m_len + 1):  # first byte plus the match; the bound applies to every copied byte
            if len(out) > max_out:
                raise ValueError("UPX stream exceeds the output limit")
            out.append(out[m_pos])
            m_pos += 1

    return bytes(out)


def decompress_nrv2d(src: bytes, word_bits: int = 32, max_out: int = 64 * 1024 * 1024) -> bytes:
    """Pure-Python UCL/UPX NRV2D decompressor."""
    br = _BitReader(src, word_bits)
    out = bytearray()
    last_m_off = 1

    while True:
        while br.getbit():
            out.append(br.read_byte())
            if len(out) > max_out:
                raise ValueError("NRV2D output exceeded safety limit")

        m_off = 1
        while True:
            m_off = (m_off << 1) + br.getbit()
            if br.getbit():
                break
            m_off = ((m_off - 1) << 1) + br.getbit()

        if m_off == 2:
            m_off = last_m_off
            m_len = br.getbit()
        else:
            m_off = (m_off - 3) * 256 + br.read_byte()
            if m_off == 0xFFFFFFFF:
                break
            m_len = (m_off ^ 0xFFFFFFFF) & 1
            m_off >>= 1
            m_off += 1
            last_m_off = m_off

        m_len = (m_len << 1) + br.getbit()
        if m_len == 0:
            m_len = 1
            while True:
                m_len = (m_len << 1) + br.getbit()
                if br.getbit():
                    break
            m_len += 2
        if m_off > 0x500:
            m_len += 1

        if m_off <= 0 or m_off > len(out):
            raise ValueError(f"NRV2D invalid match offset {m_off} at out={len(out)}")

        m_pos = len(out) - m_off
        for _ in range(m_len + 1):  # first byte plus the match; the bound applies to every copied byte
            if len(out) > max_out:
                raise ValueError("UPX stream exceeds the output limit")
            out.append(out[m_pos])
            m_pos += 1

    return bytes(out)


def decompress_nrv2e(src: bytes, word_bits: int = 32, max_out: int = 64 * 1024 * 1024) -> bytes:
    """Pure-Python UCL/UPX NRV2E decompressor."""
    br = _BitReader(src, word_bits)
    out = bytearray()
    last_m_off = 1

    while True:
        while br.getbit():
            out.append(br.read_byte())
            if len(out) > max_out:
                raise ValueError("NRV2E output exceeded safety limit")

        m_off = 1
        while True:
            m_off = (m_off << 1) + br.getbit()
            if br.getbit():
                break
            m_off = ((m_off - 1) << 1) + br.getbit()

        if m_off == 2:
            m_off = last_m_off
            m_len = br.getbit()
        else:
            m_off = (m_off - 3) * 256 + br.read_byte()
            if m_off == 0xFFFFFFFF:
                break
            m_len = (m_off ^ 0xFFFFFFFF) & 1
            m_off >>= 1
            m_off += 1
            last_m_off = m_off

        if m_len:
            m_len = 1 + br.getbit()
        elif br.getbit():
            m_len = 3 + br.getbit()
        else:
            m_len = 1
            while True:
                m_len = (m_len << 1) + br.getbit()
                if br.getbit():
                    break
            m_len += 3

        if m_off > 0x500:
            m_len += 1

        if m_off <= 0 or m_off > len(out):
            raise ValueError(f"NRV2E invalid match offset {m_off} at out={len(out)}")

        m_pos = len(out) - m_off
        for _ in range(m_len + 1):  # first byte plus the match; the bound applies to every copied byte
            if len(out) > max_out:
                raise ValueError("UPX stream exceeds the output limit")
            out.append(out[m_pos])
            m_pos += 1

    return bytes(out)


def decompress_upx_lzma(src: bytes, expected_size: int = 0) -> bytes:
    """Decompress UPX method-14 LZMA stream (2-byte UPX prop header + raw LZMA)."""
    if len(src) < 3:
        raise ValueError("UPX LZMA stream too short")
    # UPX encodes LZMA properties in 2 bytes:
    # byte0: pos_bits (pb) in bits 3..5, lit_pos_bits (lp) in bits 0..2 (or packed (pb*5+lp)<<3 | lc)
    b0, b1 = src[0], src[1]
    lc = b1 & 0x07
    lp = (b1 >> 3) & 0x07
    pb = b0 & 0x07
    if lc + lp > 4 or pb > 4:
        # Alternative UPX encoding: b0 = (pb * 5 + lp), b1 = lc
        pb = (b0 // 5) if b0 < 25 else 2
        lp = (b0 % 5) if b0 < 25 else 0
        lc = b1 if b1 <= 4 else 3
    dict_size = max(1 << 16, min(1 << 24, expected_size if expected_size > 0 else (1 << 20)))
    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_RAW,
        filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_size}],
    )
    out = dec.decompress(src[2:], max_length=expected_size if expected_size > 0 else -1)
    return out


def decompress_block(method: int, src: bytes, expected_size: int = 0) -> bytes:
    """Dispatch UPX block decompression by method ID."""
    if method == M_NRV2B_LE32:
        return decompress_nrv2b(src, 32)
    if method == M_NRV2B_8:
        return decompress_nrv2b(src, 8)
    if method == M_NRV2B_LE16:
        return decompress_nrv2b(src, 16)
    if method == M_NRV2D_LE32:
        return decompress_nrv2d(src, 32)
    if method == M_NRV2D_8:
        return decompress_nrv2d(src, 8)
    if method == M_NRV2D_LE16:
        return decompress_nrv2d(src, 16)
    if method == M_NRV2E_LE32:
        return decompress_nrv2e(src, 32)
    if method == M_NRV2E_8:
        return decompress_nrv2e(src, 8)
    if method == M_NRV2E_LE16:
        return decompress_nrv2e(src, 16)
    if method == M_LZMA:
        return decompress_upx_lzma(src, expected_size)
    raise ValueError(f"Unsupported UPX compression method: {method}")


def unfilter_x86_ct(buf: bytearray, ftid: int, cto8: int) -> None:
    """Undo UPX x86 Call-Trick (0xE8 CALL / 0xE9 JMP) filter in-place."""
    if ftid == 0 or len(buf) < 5:
        return
    # Standard UPX x86 CT filter IDs: 0x26 (ct26), 0x46 (ct46), 0x49 (ct49 - E8/E9)
    check_jmp = ftid in (0x46, 0x49, 0x26, 0x16, 0x14)
    i = 0
    end = len(buf) - 4
    while i < end:
        op = buf[i]
        if op == 0xE8 or (check_jmp and op == 0xE9):
            if buf[i + 1] == cto8:
                # Big-endian 24-bit absolute offset -> little-endian relative offset
                raw = (buf[i + 2] << 16) | (buf[i + 3] << 8) | buf[i + 4]
                rel = (raw - (i + 5)) & 0xFFFFFFFF
                struct.pack_into("<I", buf, i + 1, rel)
                i += 5
                continue
        i += 1


def _try_unpack_block_stream(data: bytes) -> tuple[bytes, dict[str, Any]] | None:
    """Unpack ELF / Mach-O / Linux UPX files using `UPX!` l_info + p_info + b_info blocks."""
    idx = 0
    while True:
        magic_pos = data.find(b"UPX!", idx)
        if magic_pos == -1:
            return None
        idx = magic_pos + 4

        # l_info (12 bytes): checksum(4), magic(4)="UPX!", lsize(2), version(1), format(1)
        # followed by p_info (12 bytes): progid(4), filesize(4), blocksize(4)
        # followed by b_info (12 bytes): sz_unc(4), sz_cpr(4), b_method(1), b_ftid(1), b_cto8(1), b_unused(1)
        for endian in ("<", ">"):
            p_off = magic_pos + 8  # right after lsize(2)+ver(1)+fmt(1)
            if p_off + 24 > len(data):
                continue
            lsize, ver, fmt = struct.unpack_from(f"{endian}HBB", data, magic_pos + 4)
            progid, orig_filesize, blocksize = struct.unpack_from(f"{endian}III", data, p_off)
            if not (64 <= orig_filesize <= 128 * 1024 * 1024):
                continue
            if not (64 <= blocksize <= 64 * 1024 * 1024):
                continue

            cur = p_off + 12
            output = bytearray()
            methods_used: list[str] = []
            blocks_ok = 0

            while cur + 12 <= len(data) and len(output) < orig_filesize:
                sz_unc, sz_cpr, b_method, b_ftid, b_cto8, _ = struct.unpack_from(f"{endian}IIBBBB", data, cur)
                cur += 12
                if sz_unc == 0 or sz_cpr == 0 or cur + sz_cpr > len(data):
                    break
                if sz_unc > 64 * 1024 * 1024:
                    break
                comp = data[cur : cur + sz_cpr]
                cur += sz_cpr

                try:
                    if sz_cpr == sz_unc:
                        dec = comp
                        methods_used.append("STORED")
                    else:
                        dec = decompress_block(b_method, comp, expected_size=sz_unc)
                        methods_used.append(METHOD_NAMES.get(b_method, f"M{b_method}"))
                except Exception:
                    blocks_ok = 0
                    break

                if b_ftid:
                    ba = bytearray(dec)
                    unfilter_x86_ct(ba, b_ftid, b_cto8)
                    dec = bytes(ba)

                output.extend(dec)
                blocks_ok += 1

            if blocks_ok > 0 and len(output) >= min(orig_filesize, 64):
                return bytes(output[:orig_filesize]), {
                    "engine": "SandAnalyze Built-in UPX (Block Stream)",
                    "upx_version": ver,
                    "upx_format": fmt,
                    "methods": sorted(set(methods_used)),
                    "blocks": blocks_ok,
                    "original_size": orig_filesize,
                }
    return None


def _try_unpack_pe_unicorn(data: bytes) -> tuple[bytes, dict[str, Any]] | None:
    """Fallback: Emulate UPX PE stub with Unicorn until it jumps to OEP in UPX0, then dump image."""
    if not data.startswith(b"MZ") or len(data) < 0x100:
        return None
    try:
        import pefile
        from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_32, UC_MODE_64, Uc
        from unicorn.x86_const import UC_X86_REG_ESP, UC_X86_REG_RSP
    except Exception:
        return None

    try:
        pe = pefile.PE(data=data, fast_load=True)
    except Exception:
        return None

    secs = pe.sections
    upx0 = next((s for s in secs if s.Name.rstrip(b"\x00").upper().startswith(b"UPX0")), None)
    upx1 = next((s for s in secs if s.Name.rstrip(b"\x00").upper().startswith(b"UPX1")), None)
    if not upx0 or not upx1:
        return None

    is_64 = pe.FILE_HEADER.Machine == 0x8664
    image_base = pe.OPTIONAL_HEADER.ImageBase
    # SizeOfImage is attacker-controlled: clamp it to what the sections actually need and to 256 MB.
    needed = max((s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in secs) if secs else 0
    size_of_image = min(max(pe.OPTIONAL_HEADER.SizeOfImage, needed, 0x20000), _MAX_EMULATED_IMAGE)
    aligned_img = (size_of_image + 0xFFF) & ~0xFFF
    oep_low = image_base + upx0.VirtualAddress
    oep_high = oep_low + max(upx0.Misc_VirtualSize, 0x1000)
    entry_va = image_base + pe.OPTIONAL_HEADER.AddressOfEntryPoint

    mu = Uc(UC_ARCH_X86, UC_MODE_64 if is_64 else UC_MODE_32)
    mu.mem_map(image_base, aligned_img)
    # Write headers + mapped sections
    hdr_sz = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(data))
    mu.mem_write(image_base, data[:hdr_sz])
    for s in secs:
        raw = data[s.PointerToRawData : s.PointerToRawData + s.SizeOfRawData]
        if raw and s.VirtualAddress + len(raw) <= aligned_img:
            mu.mem_write(image_base + s.VirtualAddress, raw)

    stack_base = 0x7FFF0000 if not is_64 else 0x7FFFF0000000
    stack_size = 0x20000
    mu.mem_map(stack_base, stack_size)
    sp = stack_base + stack_size - 0x1000
    mu.reg_write(UC_X86_REG_RSP if is_64 else UC_X86_REG_ESP, sp)

    found_oep: list[int] = []
    steps = [0]

    def _hook_code(uc: Uc, address: int, size: int, _user: Any) -> None:
        steps[0] += 1
        if oep_low <= address < oep_high:
            found_oep.append(address)
            uc.emu_stop()
        elif steps[0] > 400000:
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, _hook_code)
    try:
        mu.emu_start(entry_va, image_base + aligned_img, timeout=3000000, count=400000)
    except Exception:
        pass

    if not found_oep:
        return None

    oep = found_oep[0]
    dumped = bytearray(mu.mem_read(image_base, aligned_img))
    # Patch AddressOfEntryPoint to OEP RVA and update section raw pointers to virtual layout
    e_lfanew = pe.DOS_HEADER.e_lfanew
    struct.pack_into("<I", dumped, e_lfanew + 40, oep - image_base)
    sec_table = e_lfanew + 24 + pe.FILE_HEADER.SizeOfOptionalHeader
    for idx, s in enumerate(secs):
        so = sec_table + idx * 40
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        struct.pack_into("<I", dumped, so + 16, vsz)  # SizeOfRawData = VirtualSize
        struct.pack_into("<I", dumped, so + 20, s.VirtualAddress)  # PointerToRawData = VirtualAddress

    return bytes(dumped), {
        "engine": "SandAnalyze Built-in UPX (Unicorn OEP Dumper)",
        "oep": hex(oep),
        "oep_rva": hex(oep - image_base),
        "instructions_emulated": steps[0],
    }


def is_upx_packed(data: bytes) -> bool:
    """Quick detection of UPX headers or UPX0/UPX1 section names."""
    return (b"UPX!" in data) or (b"UPX0" in data and b"UPX1" in data)


def unpack_upx_bytes(data: bytes) -> tuple[bytes, dict[str, Any]]:
    """Unpack a UPX-packed binary completely in-process (zero external CLI tools)."""
    if not is_upx_packed(data):
        raise RuntimeError(
            "Binary is not UPX-packed (no UPX! signature or UPX0/UPX1 sections found). "
            "Use 'Carve Embedded PEs / ZIPs' or run in Sandbox for generic unpacking."
        )

    # 1. Try structural UPX! block-stream unpacker (ELF, Mach-O, Linux, BSD, generic UPX)
    res = _try_unpack_block_stream(data)
    if res is not None:
        return res

    # 2. Try Unicorn-based OEP memory dumper for Windows PE UPX binaries
    res = _try_unpack_pe_unicorn(data)
    if res is not None:
        return res

    raise RuntimeError(
        "UPX signature detected, but this binary uses a non-standard/modified UPX stub "
        "that could not be statically unpacked. Run it in ReverseEasy Sandbox to capture unpacked behavior."
    )
