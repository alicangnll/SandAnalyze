"""Extended automated regression & fuzz test suite for SandAnalyze:
- Virtual Disk & Forensic Image Containers (E01/EWF, QCOW2, VHDX, VMDK, APFS)
- Windows & Browser Artifacts (Shimcache, Amcache, Shellbags, $UsnJrnl, JumpLists, SRUM, Chrome/Edge, Firefox, Safari)
- PCAP Deep Protocols (JA4, JA4S, SSLKEYLOGFILE TLS 1.3 decryption, SMB2 carving, NTLMSSP, Kerberos v5)
- Modular Blueprint API, Background Task Queue & Malformed-Input Fuzzing

Run with:
    python3 -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import ctypes
import json
import os
import random
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
import zlib

os.environ.setdefault("SANDANALYZE_QUIET_BOOT", "1")

import app as web_app
from auth_helpers import admin_client
from sandanalyze.browser_artifacts import analyze_browser_artifact
from sandanalyze.disk_fs import browse_disk_partition, extract_disk_file
from sandanalyze.disk_image import detect_disk_container, open_disk_image
from sandanalyze.file_carver import carve_raw_files
from sandanalyze.mbr_analyzer import analyze_mbr_image, detect_mbr_image
from sandanalyze.pcap_analyzer import (
    _get_libcrypto,
    _hkdf_expand_label,
    analyze_pcap_file,
    extract_pcap_object,
)
from sandanalyze.timeline_engine import build_super_timeline
from sandanalyze.win_artifacts import (
    _LNK_CLSID,
    analyze_windows_artifact,
    detect_windows_artifact,
)


def _build_mbr_fat32_disk() -> bytes:
    """Create a minimal 64 KB raw disk with valid MBR + FAT32 partition at LBA 1 containing a deleted file."""
    disk = bytearray(65536)
    # MBR partition #1: FAT32 LBA (0x0C), start LBA 1, 120 sectors
    disk[446] = 0x80
    disk[446 + 4] = 0x0C
    struct.pack_into("<II", disk, 446 + 8, 1, 120)
    disk[510:512] = b"\x55\xaa"

    # FAT32 partition starting at offset 512 (LBA 1)
    p = 512
    struct.pack_into("<H", disk, p + 11, 512)  # bytes/sector
    disk[p + 13] = 1  # sectors/cluster
    struct.pack_into("<H", disk, p + 14, 1)  # reserved sectors
    disk[p + 16] = 1  # num FATs
    struct.pack_into("<I", disk, p + 36, 1)  # FAT size (sectors)
    struct.pack_into("<I", disk, p + 44, 2)  # root cluster
    disk[p + 82 : p + 90] = b"FAT32   "
    disk[p + 510 : p + 512] = b"\x55\xaa"

    # Root directory at p + 1024: deleted file ?ECRET.TXT pointing to cluster 3 (p + 1536)
    d = p + 1024
    disk[d : d + 11] = b"\xe5ECRET  TXT"
    disk[d + 11] = 0x20
    struct.pack_into("<H", disk, d + 26, 3)
    struct.pack_into("<I", disk, d + 28, 11)
    disk[p + 1536 : p + 1547] = b"E01_SECRET!"
    # Embed a small PDF at offset 8192 for carver testing inside container
    pdf = b"%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n"
    disk[8192 : 8192 + len(pdf)] = pdf
    return bytes(disk)


def _build_e01_from_raw(raw: bytes) -> bytes:
    """Pack raw disk bytes into a valid E01 / EWF v1 image with zlib-compressed 32 KB chunks."""
    out = bytearray(b"EVF\x09\x0d\x0a\xff\x00\x01\x01\x00\x00\x00")
    chunk_sz = 32768
    chunks = [raw[i : i + chunk_sz].ljust(chunk_sz, b"\x00") for i in range(0, len(raw), chunk_sz)]

    def _sec(stype: str, body: bytes, is_last: bool = False) -> None:
        start = len(out)
        total = 76 + len(body)
        nxt = start if is_last else start + total
        hdr = bytearray(76)
        hdr[: len(stype)] = stype.encode("ascii")
        struct.pack_into("<QQ", hdr, 16, nxt, total)
        out.extend(hdr)
        out.extend(body)

    hdr_txt = "1\nmain\nc\tn\ta\te\nCASE-42\tEV-1\tTestDisk\tAnalyst\n".encode("latin-1")
    _sec("header", zlib.compress(hdr_txt))

    vol = bytearray(1052)
    struct.pack_into("<III", vol, 4, len(chunks), 64, 512)
    struct.pack_into("<Q", vol, 16, len(raw) // 512)
    _sec("volume", bytes(vol))

    # Sectors section
    sec_start = len(out)
    sec_body = bytearray()
    offsets: list[int] = []
    for ch in chunks:
        offsets.append((sec_start + 76 + len(sec_body)) | 0x80000000)
        sec_body.extend(zlib.compress(ch))
    _sec("sectors", bytes(sec_body))

    # Table section
    tbl = bytearray(24 + len(offsets) * 4)
    struct.pack_into("<I", tbl, 0, len(offsets))
    struct.pack_into("<Q", tbl, 8, 0)
    for i, off in enumerate(offsets):
        struct.pack_into("<I", tbl, 24 + i * 4, off)
    _sec("table", bytes(tbl))
    _sec("done", b"", is_last=True)
    return bytes(out)


def _build_qcow2_from_raw(raw: bytes) -> bytes:
    """Build a valid QCOW2 v3 image (64 KB clusters) with cluster 0 raw-deflate compressed."""
    csz = 65536
    cbits = 16
    l1_off = csz
    l2_off = csz * 2
    data_off = csz * 3

    comp_obj = zlib.compressobj(level=6, wbits=-15)
    comp_cluster = comp_obj.compress(raw[:csz].ljust(csz, b"\x00")) + comp_obj.flush()
    csectors = (len(comp_cluster) + 511) // 512

    img = bytearray(data_off + csectors * 512)
    struct.pack_into(">4sIQIIQIIQ", img, 0, b"QFI\xfb", 3, 0, 0, cbits, len(raw), 0, 1, l1_off)
    struct.pack_into(">Q", img, l1_off, l2_off)
    x = 62 - (cbits - 8)
    l2_ent = (1 << 62) | ((csectors - 1) << x) | data_off
    struct.pack_into(">Q", img, l2_off, l2_ent)
    img[data_off : data_off + len(comp_cluster)] = comp_cluster
    return bytes(img)


def _build_vhdx_from_raw(raw: bytes) -> bytes:
    """Build a valid minimal Hyper-V VHDX container holding `raw` in block 0."""
    img = bytearray(4 * 1024 * 1024)
    img[0:8] = b"vhdxfile"
    bat_off = 0x100000  # 1 MB
    meta_off = 0x200000  # 2 MB
    payload_off = 0x300000  # 3 MB

    # Region Table @ 0x30000
    rt = 0x30000
    img[rt : rt + 4] = b"regi"
    struct.pack_into("<I", img, rt + 8, 2)
    img[rt + 16 : rt + 32] = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08").bytes_le
    struct.pack_into("<QI", img, rt + 32, bat_off, 65536)
    img[rt + 48 : rt + 64] = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E").bytes_le
    struct.pack_into("<QI", img, rt + 64, meta_off, 65536)

    # Metadata Region @ 2 MB
    img[meta_off : meta_off + 8] = b"metadata"
    struct.pack_into("<H", img, meta_off + 10, 3)
    items = [
        ("CAA16737-FA36-4D43-B3B6-33F0AA44E76B", struct.pack("<II", 1024 * 1024, 0)),
        ("2FA54224-CD1B-4876-B211-5DBED83BF4B8", struct.pack("<Q", 1024 * 1024)),
        ("8141BF1D-A96F-4709-BA47-F233A8FAAB5F", struct.pack("<I", 512)),
    ]
    v_cursor = 0x1000
    for i, (g, val) in enumerate(items):
        eo = meta_off + 32 + i * 32
        img[eo : eo + 16] = uuid.UUID(g).bytes_le
        struct.pack_into("<II", img, eo + 16, v_cursor, len(val))
        img[meta_off + v_cursor : meta_off + v_cursor + len(val)] = val
        v_cursor += 64

    # BAT entry 0: state=6 (PAYLOAD_BLOCK_FULLY_PRESENT), file_offset_mb = 3
    struct.pack_into("<Q", img, bat_off, (3 << 20) | 6)
    img[payload_off : payload_off + len(raw)] = raw
    return bytes(img)


def _build_vmdk_sparse_from_raw(raw: bytes) -> bytes:
    """Build a valid VMware streamOptimized sparse VMDK (`KDMV`) containing `raw`."""
    grain_sec = 128  # 64 KB
    gd_sec = 4
    gt_sec = 5
    grain_data_sec = 10
    comp = zlib.compress(raw[:65536].ljust(65536, b"\x00"))
    marker = struct.pack("<QI", 0, len(comp)) + comp

    total_len = grain_data_sec * 512 + len(marker) + 512
    img = bytearray(total_len)
    struct.pack_into(
        "<4sIIQQQQIQQQBBBBBH",
        img,
        0,
        b"KDMV", 3, 0x30001, 128, grain_sec, 1, 1, 512, 0, gd_sec, 10, 0, 10, 32, 13, 10, 1,
    )
    desc = b"# Disk DescriptorFile\nversion=1\n"
    img[512 : 512 + len(desc)] = desc
    struct.pack_into("<I", img, gd_sec * 512, gt_sec)
    struct.pack_into("<I", img, gt_sec * 512, grain_data_sec)
    img[grain_data_sec * 512 : grain_data_sec * 512 + len(marker)] = marker
    return bytes(img)


def _build_minimal_regf_with_artifacts() -> bytes:
    """Build a synthetic Windows `regf` hive containing Shimcache, Amcache, and Shellbags."""
    buf = bytearray(0x4000)
    buf[0:4] = b"regf"
    struct.pack_into("<Q", buf, 0x0C, 133500000000000000)
    struct.pack_into("<II", buf, 0x14, 1, 5)
    struct.pack_into("<I", buf, 0x24, 0x20)  # root cell rel offset
    struct.pack_into("<I", buf, 0x28, 0x3000)
    buf[0x1000:0x1004] = b"hbin"

    cursor = 0x20  # relative to 0x1000

    def _alloc_cell(payload: bytes) -> int:
        nonlocal cursor
        rel = cursor
        sz = ((4 + len(payload) + 7) // 8) * 8
        struct.pack_into("<i", buf, 0x1000 + rel, -sz)
        buf[0x1000 + rel + 4 : 0x1000 + rel + 4 + len(payload)] = payload
        cursor += sz
        return rel

    def _make_vk(name: str, vtype: int, raw_data: bytes) -> int:
        doff = _alloc_cell(raw_data)
        nb = name.encode("ascii")
        vk = bytearray(20 + len(nb))
        vk[0:2] = b"vk"
        struct.pack_into("<HIIIH", vk, 2, len(nb), len(raw_data), doff, vtype, 1)
        vk[20:] = nb
        return _alloc_cell(bytes(vk))

    def _make_nk(name: str, sub_offs: list[int], vk_offs: list[int]) -> int:
        sub_list_off = 0xFFFFFFFF
        if sub_offs:
            li = bytearray(4 + len(sub_offs) * 4)
            li[0:2] = b"li"
            struct.pack_into("<H", li, 2, len(sub_offs))
            for i, o in enumerate(sub_offs):
                struct.pack_into("<I", li, 4 + i * 4, o)
            sub_list_off = _alloc_cell(bytes(li))
        val_list_off = 0xFFFFFFFF
        if vk_offs:
            vl = bytearray(len(vk_offs) * 4)
            for i, o in enumerate(vk_offs):
                struct.pack_into("<I", vl, i * 4, o)
            val_list_off = _alloc_cell(bytes(vl))
        nb = name.encode("ascii")
        nk = bytearray(76 + len(nb))
        nk[0:2] = b"nk"
        struct.pack_into("<H", nk, 2, 0x20)
        struct.pack_into("<Q", nk, 4, 133500000000000000)
        struct.pack_into("<I", nk, 20, len(sub_offs))
        struct.pack_into("<I", nk, 28, sub_list_off)
        struct.pack_into("<I", nk, 36, len(vk_offs))
        struct.pack_into("<I", nk, 40, val_list_off)
        struct.pack_into("<H", nk, 72, len(nb))
        nk[76:] = nb
        return _alloc_cell(bytes(nk))

    # Reserve root nk at 0x20 by writing children after 0x100
    cursor = 0x100

    # 1. Shimcache Win10 `10ts` blob
    sc_path = r"\??\C:\Windows\Temp\implant.exe".encode("utf-16le")
    sc_body = struct.pack("<H", len(sc_path)) + sc_path + struct.pack("<QI", 133500000000000000, 0)
    sc_blob = b"\x30\x00\x00\x00" + b"\x00" * 44 + b"10ts" + struct.pack("<II", 0, len(sc_body)) + sc_body
    vk_shim = _make_vk("AppCompatCache", 3, sc_blob)

    # 2. Amcache InventoryApplicationFile child
    vk_am_p = _make_vk("LowerCaseLongPath", 1, r"c:\users\public\loader.dll".encode("utf-16le") + b"\x00\x00")
    vk_am_h = _make_vk("FileId", 1, "0000aabbccddeeff00112233445566778899aabb".encode("utf-16le") + b"\x00\x00")
    vk_am_pub = _make_vk("Publisher", 1, "TestCorp".encode("utf-16le") + b"\x00\x00")
    nk_am_item = _make_nk("entry1", [], [vk_am_p, vk_am_h, vk_am_pub])
    nk_am_dir = _make_nk("InventoryApplicationFile", [nk_am_item], [])

    # 3. Shellbags BagMRU entry (Folder 0x31 with 0xBEEF0004 Unicode long name)
    u_name = "ExfilStaging".encode("utf-16le") + b"\x00\x00"
    ext_blk = struct.pack("<HH", 44 + len(u_name), 8) + b"\x04\x00\xef\xbe" + b"\x00" * 36 + u_name
    sb_body = bytearray(14)
    sb_body[2] = 0x31
    struct.pack_into("<HH", sb_body, 8, (44 << 9) | (6 << 5) | 15, (12 << 11) | (30 << 5))
    sb_raw = bytes(sb_body) + b"EXFIL~1\x00" + ext_blk
    sb_item = struct.pack("<H", len(sb_raw)) + sb_raw[2:]
    vk_sb = _make_vk("0", 3, sb_item)
    nk_bag = _make_nk("BagMRU", [], [vk_sb])

    # Write root nk at fixed rel offset 0x20
    sub_offs = [nk_am_dir, nk_bag]
    li = bytearray(4 + len(sub_offs) * 4)
    li[0:2] = b"li"
    struct.pack_into("<H", li, 2, len(sub_offs))
    for i, o in enumerate(sub_offs):
        struct.pack_into("<I", li, 4 + i * 4, o)
    sub_list_off = _alloc_cell(bytes(li))
    vl_off = _alloc_cell(struct.pack("<I", vk_shim))

    nk = bytearray(76 + 4)
    nk[0:2] = b"nk"
    struct.pack_into("<H", nk, 2, 0x20)
    struct.pack_into("<Q", nk, 4, 133500000000000000)
    struct.pack_into("<I", nk, 20, len(sub_offs))
    struct.pack_into("<I", nk, 28, sub_list_off)
    struct.pack_into("<I", nk, 36, 1)
    struct.pack_into("<I", nk, 40, vl_off)
    struct.pack_into("<H", nk, 72, 4)
    nk[76:80] = b"Root"
    sz = ((4 + len(nk) + 7) // 8) * 8
    struct.pack_into("<i", buf, 0x1000 + 0x20, -sz)
    buf[0x1000 + 0x24 : 0x1000 + 0x24 + len(nk)] = nk
    return bytes(buf)


def _build_lnk_payload(target_rel: str, args: str) -> bytes:
    """Create a minimal valid MS-SHLLINK (.lnk) binary."""
    flags = 0x08 | 0x20 | 0x80  # RelativePath + Arguments + IsUnicode
    hdr = bytearray(76)
    hdr[0:4] = b"\x4c\x00\x00\x00"
    hdr[4:20] = _LNK_CLSID
    struct.pack_into("<I", hdr, 20, flags)
    struct.pack_into("<QQQ", hdr, 28, 133500000000000000, 133500000000000000, 133500000000000000)
    body = bytearray(hdr)
    for s in (target_rel, args):
        enc = s.encode("utf-16le")
        body.extend(struct.pack("<H", len(s)) + enc)
    return bytes(body)


def _wrap_pcap(packets: list[tuple[float, bytes]]) -> bytes:
    """Wrap raw IPv4 packets (DLT 101 Raw IP) into a classic LE libpcap file."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    for ts, ip_pkt in packets:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        out.extend(struct.pack("<IIII", sec, usec, len(ip_pkt), len(ip_pkt)))
        out.extend(ip_pkt)
    return bytes(out)


def _ipv4_tcp(src_ip: str, sp: int, dst_ip: str, dp: int, payload: bytes, flags: int = 0x18) -> bytes:
    import socket

    tcp_hdr = struct.pack("!HHIIHHHH", sp, dp, 1, 1, (5 << 12) | flags, 65535, 0, 0)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(tcp_hdr) + len(payload), 1, 0, 64, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    return ip_hdr + tcp_hdr + payload


def _aes128_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes] | None:
    lib = _get_libcrypto()
    if lib is None:
        return None
    lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_void_p, ctypes.c_int]
    lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
    ctx = lib.EVP_CIPHER_CTX_new()
    try:
        lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_128_gcm(), None, None, None)
        lib.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(nonce), None)
        lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce)
        n = ctypes.c_int(0)
        lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(n), aad, len(aad))
        out = ctypes.create_string_buffer(len(plaintext) + 16)
        c1 = ctypes.c_int(0)
        lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(c1), plaintext, len(plaintext))
        c2 = ctypes.c_int(0)
        lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(out, c1.value), ctypes.byref(c2))
        tag = ctypes.create_string_buffer(16)
        lib.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag)  # EVP_CTRL_GCM_GET_TAG = 0x10
        return out.raw[: c1.value + c2.value], tag.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


class TestVirtualDiskAndForensicContainers(unittest.TestCase):
    def test_e01_qcow2_vhdx_vmdk_and_apfs(self) -> None:
        raw_disk = _build_mbr_fat32_disk()
        with tempfile.TemporaryDirectory() as tmp:
            # 1. E01 / EWF
            e01_p = os.path.join(tmp, "evidence.E01")
            with open(e01_p, "wb") as f:
                f.write(_build_e01_from_raw(raw_disk))
            self.assertEqual(detect_disk_container(e01_p)["kind"], "e01")
            self.assertTrue(detect_mbr_image(e01_p)["is_mbr"])
            mb = analyze_mbr_image(e01_p)
            self.assertEqual(mb["container"]["case_number"], "CASE-42")
            self.assertEqual(mb["container"]["examiner"], "Analyst")
            self.assertEqual(mb["partitions"][0]["vbr_fs"], "FAT32")
            fs = browse_disk_partition(e01_p, 512)
            self.assertEqual(fs["filesystem"], "FAT32")
            self.assertEqual(fs["deleted_count"], 1)
            _, rec = extract_disk_file(e01_p, 512, fs["entries"][0]["id"])
            self.assertEqual(rec, b"E01_SECRET!")
            cv = carve_raw_files(e01_p, max_scan_mb=2)
            self.assertIn("PDF Document", cv["by_kind"])

            # 2. QCOW2 v3 (raw deflate compressed cluster)
            qcow_p = os.path.join(tmp, "vm.qcow2")
            with open(qcow_p, "wb") as f:
                f.write(_build_qcow2_from_raw(raw_disk))
            self.assertEqual(detect_disk_container(qcow_p)["kind"], "qcow2")
            mb_q = analyze_mbr_image(qcow_p)
            self.assertEqual(mb_q["container"]["version"], 3)
            self.assertEqual(mb_q["partitions"][0]["vbr_fs"], "FAT32")
            fs_q = browse_disk_partition(qcow_p, 512)
            self.assertEqual(fs_q["deleted_count"], 1)

            # 3. Hyper-V VHDX
            vhdx_p = os.path.join(tmp, "vm.vhdx")
            with open(vhdx_p, "wb") as f:
                f.write(_build_vhdx_from_raw(raw_disk))
            self.assertEqual(detect_disk_container(vhdx_p)["kind"], "vhdx")
            mb_v = analyze_mbr_image(vhdx_p)
            self.assertEqual(mb_v["partitions"][0]["vbr_fs"], "FAT32")

            # 4. VMware VMDK streamOptimized sparse
            vmdk_p = os.path.join(tmp, "vm.vmdk")
            with open(vmdk_p, "wb") as f:
                f.write(_build_vmdk_sparse_from_raw(raw_disk))
            self.assertEqual(detect_disk_container(vmdk_p)["kind"], "vmdk_sparse")
            mb_m = analyze_mbr_image(vmdk_p)
            self.assertTrue(mb_m["container"]["compressed"])
            self.assertEqual(mb_m["partitions"][0]["vbr_fs"], "FAT32")

            # 5. Apple APFS container (`NXSB`) + volume (`APSB`)
            apfs = bytearray(16384)
            apfs[32:36] = b"NXSB"
            struct.pack_into("<IQ", apfs, 36, 4096, 4)
            apfs[72:88] = uuid.uuid4().bytes
            # Volume block at offset 4096
            voff = 4096
            apfs[voff + 32 : voff + 36] = b"APSB"
            struct.pack_into("<Q", apfs, voff + 80, 0x0)  # encrypted (FileVault)
            struct.pack_into("<QQ", apfs, voff + 184, 1234, 56)
            apfs[voff + 240 : voff + 256] = uuid.uuid4().bytes
            apfs[voff + 256 : voff + 265] = b"newfs_apfs"[:9]
            struct.pack_into("<Q", apfs, voff + 288, 1_700_000_000_000_000_000)
            apfs[voff + 704 : voff + 716] = b"Macintosh HD"
            apfs_p = os.path.join(tmp, "macos.apfs")
            with open(apfs_p, "wb") as f:
                f.write(apfs)
            apfs_res = browse_disk_partition(apfs_p, 0)
            self.assertEqual(apfs_res["filesystem"], "Apple APFS")
            self.assertEqual(len(apfs_res["volumes"]), 1)
            self.assertEqual(apfs_res["volumes"][0]["name"], "Macintosh HD")
            self.assertTrue(apfs_res["volumes"][0]["encrypted"])


class TestWindowsAndBrowserArtifacts(unittest.TestCase):
    def test_shimcache_amcache_shellbags_usn_jumplist_srum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Registry hive with Shimcache + Amcache + Shellbags
            hive_p = os.path.join(tmp, "SYSTEM.hive")
            with open(hive_p, "wb") as f:
                f.write(_build_minimal_regf_with_artifacts())
            reg = analyze_windows_artifact(hive_p)
            self.assertEqual(reg["kind"], "regf")
            self.assertEqual(len(reg["shimcache"]), 1)
            self.assertIn("implant.exe", reg["shimcache"][0]["path"])
            self.assertEqual(len(reg["amcache"]), 1)
            self.assertIn("loader.dll", reg["amcache"][0]["path"])
            self.assertEqual(len(reg["shellbags"]), 1)
            self.assertEqual(reg["shellbags"][0]["name"], "ExfilStaging")

            # 2. NTFS $UsnJrnl:$J (with leading sparse zeros)
            usn_p = os.path.join(tmp, "$UsnJrnl_$J")
            fname = "ransom.enc".encode("utf-16le")
            rec = bytearray(60 + len(fname))
            struct.pack_into("<IHH", rec, 0, len(rec), 2, 0)
            struct.pack_into("<QQqQI", rec, 8, 42, 5, 1024, 133500000000000000, 0x00000100 | 0x00000200 | 0x80000000)
            struct.pack_into("<IHH", rec, 52, 0x20, len(fname), 60)
            rec[60:] = fname
            with open(usn_p, "wb") as f:
                f.write(b"\x00" * 64 + bytes(rec))
            usn_res = analyze_windows_artifact(usn_p)
            self.assertEqual(usn_res["kind"], "usnjrnl")
            self.assertEqual(usn_res["records"][0]["filename"], "ransom.enc")
            self.assertIn("FILE_DELETE", usn_res["records"][0]["reasons"])

            # 3. JumpList (.customDestinations-ms with embedded LNK)
            jl_p = os.path.join(tmp, "1b4dd67f29cb1962.customDestinations-ms")
            with open(jl_p, "wb") as f:
                f.write(b"\x02\x00\x00\x00" + _build_lnk_payload(r"C:\Windows\System32\cmd.exe", "/c whoami"))
            jl_res = analyze_windows_artifact(jl_p)
            self.assertEqual(jl_res["kind"], "jumplist")
            self.assertEqual(len(jl_res["entries"]), 1)
            self.assertIn("cmd.exe", jl_res["entries"][0]["target_path"])

            # 4. SRUM (SRUDB.dat ESE header + provider GUID + tracked exe + SID)
            srum_p = os.path.join(tmp, "SRUDB.dat")
            ese = bytearray(8192)
            ese[4:8] = b"\xef\xcd\xab\x89"
            struct.pack_into("<II", ese, 8, 0x620, 20)
            struct.pack_into("<I", ese, 52, 3)
            struct.pack_into("<I", ese, 236, 4096)
            g_bytes = b"{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"
            ese[4096 : 4096 + len(g_bytes)] = g_bytes
            app_u16 = r"\Device\HarddiskVolume2\Windows\System32\powershell.exe".encode("utf-16le")
            ese[4200 : 4200 + len(app_u16)] = app_u16
            sid_b = b"S-1-5-21-3623811015-3361044348-30300820-1013"
            ese[4600 : 4600 + len(sid_b)] = sid_b
            with open(srum_p, "wb") as f:
                f.write(ese)
            srum_res = analyze_windows_artifact(srum_p)
            self.assertEqual(srum_res["kind"], "srum")
            self.assertEqual(srum_res["providers"][0]["provider"], "Application Resource Usage")
            self.assertTrue(any("powershell.exe" in a.lower() for a in srum_res["applications"]))
            self.assertEqual(srum_res["sids"][0], sid_b.decode())

    def test_chrome_firefox_safari_and_extension_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Chrome History DB
            ch_p = os.path.join(tmp, "History")
            conn = sqlite3.connect(ch_p)
            conn.execute("CREATE TABLE urls (id INT, url TEXT, title TEXT, visit_count INT, last_visit_time INT)")
            conn.execute("CREATE TABLE visits (id INT, url INT, visit_time INT)")
            conn.execute("CREATE TABLE downloads (id INT, target_path TEXT, total_bytes INT, start_time INT, end_time INT, state INT, tab_url TEXT)")
            conn.execute("INSERT INTO urls VALUES (1, 'https://evil.example/drop', 'Dropper', 3, 13350000000000000)")
            conn.execute("INSERT INTO downloads VALUES (1, 'C:\\Users\\a\\Downloads\\stage.exe', 4096, 13350000000000000, 13350000001000000, 1, 'http://203.0.113.99/stage.exe')")
            conn.commit()
            conn.close()
            br = analyze_browser_artifact(ch_p)
            self.assertEqual(br["kind"], "chromium_history")
            self.assertEqual(len(br["urls"]), 1)
            self.assertEqual(len(br["downloads"]), 1)
            self.assertGreaterEqual(len(br["anomalies"]), 2)

            # Firefox places.sqlite
            ff_p = os.path.join(tmp, "places.sqlite")
            conn = sqlite3.connect(ff_p)
            conn.execute("CREATE TABLE moz_places (id INT, url TEXT, title TEXT, visit_count INT, last_visit_date INT)")
            conn.execute("CREATE TABLE moz_historyvisits (id INT, place_id INT, visit_date INT)")
            conn.execute("INSERT INTO moz_places VALUES (1, 'https://mozilla.example/page', 'Moz', 5, 1700000000000000)")
            conn.commit()
            conn.close()
            ff = analyze_browser_artifact(ff_p)
            self.assertEqual(ff["kind"], "firefox_places")
            self.assertEqual(ff["urls"][0]["title"], "Moz")

            # Safari History.db
            sf_p = os.path.join(tmp, "History.db")
            conn = sqlite3.connect(sf_p)
            conn.execute("CREATE TABLE history_items (id INT, url TEXT, visit_count INT)")
            conn.execute("CREATE TABLE history_visits (id INT, history_item INT, title TEXT, visit_time REAL)")
            conn.execute("INSERT INTO history_items VALUES (1, 'https://apple.example/test', 2)")
            conn.execute("INSERT INTO history_visits VALUES (1, 1, 'AppleTest', 720000000.0)")
            conn.commit()
            conn.close()
            sf = analyze_browser_artifact(sf_p)
            self.assertEqual(sf["kind"], "safari_history")
            self.assertIn("2023-", sf["urls"][0]["last_visit_utc"])

            # Extension manifest.json
            ext_p = os.path.join(tmp, "manifest.json")
            with open(ext_p, "w", encoding="utf-8") as f:
                json.dump({"manifest_version": 3, "name": "StealerExt", "version": "1.0", "permissions": ["cookies", "nativeMessaging", "<all_urls>"]}, f)
            ex = analyze_browser_artifact(ext_p)
            self.assertEqual(ex["kind"], "browser_extension")
            self.assertGreaterEqual(ex["summary"]["high_risk_count"], 3)

            # Super Timeline includes Browser events
            tl = build_super_timeline([("History", ch_p)])
            self.assertGreaterEqual(tl["total_events"], 2)


class TestPcapProtocolDepth(unittest.TestCase):
    def test_ja4_ja4s_tls13_keylog_smb2_ntlm_kerberos(self) -> None:
        client_rand = bytes.fromhex("11" * 32)
        server_rand = bytes.fromhex("22" * 32)
        traffic_secret = bytes.fromhex("aa" * 32)

        # Build TLS 1.3 ClientHello (SNI=c2.example.org, ALPN=h2, supported_versions=TLS 1.3)
        sni_host = b"c2.example.org"
        sni_ext = struct.pack("!HHHBH", 0, len(sni_host) + 5, len(sni_host) + 3, 0, len(sni_host)) + sni_host
        alpn_ext = struct.pack("!HHHB", 16, 5, 3, 2) + b"h2"
        sv_ext = struct.pack("!HHBH", 43, 3, 2, 0x0304)
        sig_ext = struct.pack("!HHHH", 13, 4, 2, 0x0403)
        exts = sni_ext + alpn_ext + sv_ext + sig_ext
        ch_body = struct.pack("!H", 0x0303) + client_rand + b"\x00" + struct.pack("!HH", 2, 0x1301) + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
        ch_hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
        ch_rec = b"\x16\x03\x01" + struct.pack("!H", len(ch_hs)) + ch_hs

        # Build TLS 1.3 ServerHello (cipher 0x1301, supported_versions=0x0304)
        sh_exts = struct.pack("!HHH", 43, 2, 0x0304)
        sh_body = struct.pack("!H", 0x0303) + server_rand + b"\x00" + struct.pack("!HB", 0x1301, 0) + struct.pack("!H", len(sh_exts)) + sh_exts
        sh_hs = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
        sh_rec = b"\x16\x03\x03" + struct.pack("!H", len(sh_hs)) + sh_hs

        # Encrypt a real TLS 1.3 Application Data record (0x17) using traffic_secret
        key = _hkdf_expand_label(traffic_secret, b"key", b"", 16, "sha256")
        iv = _hkdf_expand_label(traffic_secret, b"iv", b"", 12, "sha256")
        inner_pt = b"GET /secret_beacon HTTP/1.1\r\nHost: c2.example.org\r\n\r\n\x17"
        app_hdr = b"\x17\x03\x03" + struct.pack("!H", len(inner_pt) + 16)
        enc_pair = _aes128_gcm_encrypt(key, iv, inner_pt, app_hdr)
        app_rec = (app_hdr + enc_pair[0] + enc_pair[1]) if enc_pair else b""

        # Build SMB2 TREE_CONNECT (\\DC01\ADMIN$) + CREATE (drop.exe) + CREATE resp + WRITE (PE bytes)
        def _smb2(cmd: int, flags: int, body: bytes) -> bytes:
            hdr = bytearray(64)
            hdr[0:4] = b"\xfeSMB"
            struct.pack_into("<H", hdr, 4, 64)
            struct.pack_into("<H", hdr, 12, cmd)
            struct.pack_into("<I", hdr, 16, flags)
            pkt = bytes(hdr) + body
            return b"\x00" + len(pkt).to_bytes(3, "big") + pkt

        share_u16 = r"\\DC01\ADMIN$".encode("utf-16le")
        tc_body = struct.pack("<HHHH", 9, 0, 72, len(share_u16)) + share_u16
        fn_u16 = "drop.exe".encode("utf-16le")
        cr_req = bytearray(56)
        struct.pack_into("<HH", cr_req, 44, 120, len(fn_u16))
        cr_req.extend(fn_u16)
        file_id = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
        cr_resp = bytearray(88)
        cr_resp[64:80] = file_id
        pe_bytes = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64) + b"PE\x00\x00" + b"PAYLOAD_SMB2"
        wr_req = bytearray(48)
        struct.pack_into("<H", wr_req, 2, 112)
        struct.pack_into("<I", wr_req, 4, len(pe_bytes))
        struct.pack_into("<Q", wr_req, 8, 0)
        wr_req[16:32] = file_id
        wr_req.extend(pe_bytes)

        # Build NTLMSSP Type 3 (NTLMv1 24-byte NT response)
        dom_b = "CORP".encode("utf-16le")
        usr_b = "admin".encode("utf-16le")
        wks_b = "WKSTN1".encode("utf-16le")
        nt_b = b"\xaa" * 24
        ntlm = bytearray(64)
        ntlm[0:8] = b"NTLMSSP\x00"
        struct.pack_into("<I", ntlm, 8, 3)
        off_cur = 64
        for hdr_off, sec in ((20, nt_b), (28, dom_b), (36, usr_b), (44, wks_b)):
            struct.pack_into("<HHI", ntlm, hdr_off, len(sec), len(sec), off_cur)
            ntlm.extend(sec)
            off_cur += len(sec)

        # Build minimal Kerberos v5 TGS-REP (0x6D) with realm, service SPN, and etype=23 (RC4-HMAC)
        def _tlv(tag: int, val: bytes) -> bytes:
            return bytes([tag, len(val)]) + val
        krb_inner = _tlv(0x30, _tlv(0x1B, b"CORP.LOCAL") + _tlv(0x1B, b"svc_sql") + _tlv(0xA0, _tlv(0x02, b"\x17")))
        krb_pdu = _tlv(0x6D, krb_inner)

        pkts = [
            (1700000001.0, _ipv4_tcp("10.0.0.5", 50000, "93.184.216.34", 443, ch_rec)),
            (1700000001.1, _ipv4_tcp("93.184.216.34", 443, "10.0.0.5", 50000, sh_rec)),
            (1700000002.0, _ipv4_tcp("10.0.0.5", 50001, "10.0.0.10", 445, _smb2(0x0003, 0, tc_body))),
            (1700000002.1, _ipv4_tcp("10.0.0.5", 50001, "10.0.0.10", 445, _smb2(0x0005, 0, bytes(cr_req)))),
            (1700000002.2, _ipv4_tcp("10.0.0.10", 445, "10.0.0.5", 50001, _smb2(0x0005, 1, bytes(cr_resp)))),
            (1700000002.3, _ipv4_tcp("10.0.0.5", 50001, "10.0.0.10", 445, _smb2(0x0009, 0, bytes(wr_req)))),
            (1700000002.4, _ipv4_tcp("10.0.0.5", 50002, "10.0.0.10", 445, bytes(ntlm))),
            (1700000002.5, _ipv4_tcp("10.0.0.10", 88, "10.0.0.5", 50003, krb_pdu)),
        ]
        if app_rec:
            pkts.insert(2, (1700000001.2, _ipv4_tcp("10.0.0.5", 50000, "93.184.216.34", 443, app_rec)))

        keylog = f"CLIENT_TRAFFIC_SECRET_0 {client_rand.hex()} {traffic_secret.hex()}\n"
        with tempfile.TemporaryDirectory() as tmp:
            pp = os.path.join(tmp, "deep.pcap")
            with open(pp, "wb") as f:
                f.write(_wrap_pcap(pkts))

            res = analyze_pcap_file(pp, keylog_text=keylog)
            # JA4 & JA4S
            self.assertEqual(len(res["tls"]), 1)
            self.assertTrue(res["tls"][0]["ja4"].startswith("t13d0104h2_"))
            self.assertTrue(res["tls"][0]["ja4s"].startswith("t130100_1301_"))

            # TLS 1.3 SSLKEYLOGFILE decryption
            if enc_pair:
                self.assertEqual(len(res["tls_decrypted"]), 1)
                self.assertTrue(any("GET /secret_beacon" in r["preview"] for r in res["tls_decrypted"][0]["decrypted_records"]))

            # SMB2 file carving + admin share anomaly
            self.assertEqual(len(res["smb_files"]), 1)
            self.assertEqual(res["smb_files"][0]["filename"], "drop.exe")
            cname, cdata = extract_pcap_object(pp, 0)
            self.assertEqual(cname, "drop.exe")
            self.assertEqual(cdata, pe_bytes)

            # NTLMSSP + Kerberos auth extraction & anomalies
            protos = {a["protocol"] for a in res["auth"]}
            self.assertIn("NTLM", protos)
            self.assertIn("Kerberos", protos)
            cats = {a["category"] for a in res["anomalies"]}
            self.assertIn("smb_admin_share", cats)
            self.assertIn("smb_executable_write", cats)
            self.assertIn("ntlmv1_downgrade", cats)
            self.assertIn("kerberos_rc4_ticket", cats)


class TestYaraFallbackEngine(unittest.TestCase):
    """yara-python is optional: the built-in matcher must engage whenever the real module is absent."""

    def test_rules_directory_cannot_masquerade_as_yara_python(self) -> None:
        # A `yara/` directory on sys.path (as in the Docker image, where yara-python is not installed)
        # imports as a module object without `compile`; the engine must treat that as "not installed".
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "yara"))
            env = {**os.environ, "PYTHONPATH": os.pathsep.join([tmp, os.path.dirname(os.path.dirname(os.path.abspath(__file__)))])}
            env.pop("SANDANALYZE_QUIET_BOOT", None)
            out = subprocess.run(
                [sys.executable, "-B", "-W", "ignore", "-c", "import sandanalyze.yara_engine as ye; print(ye.yara is None)"],
                env=env, capture_output=True, text=True, timeout=90,
            )
            self.assertEqual(out.returncode, 0, out.stderr)
            self.assertEqual(out.stdout.strip(), "True")

    def test_builtin_fallback_scans_when_yara_python_is_unavailable(self) -> None:
        from sandanalyze import yara_engine

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "yara"))
            with open(os.path.join(tmp, "yara", "probe.yar"), "w", encoding="utf-8") as f:
                f.write('rule SandAnalyzeProbe {\n  strings:\n    $a = "UNIQUE-MARKER-7f3a"\n  condition:\n    any of them\n}\n')
            sample = os.path.join(tmp, "sample.bin")
            with open(sample, "wb") as f:
                f.write(b"MZ" + b"\x00" * 64 + b"UNIQUE-MARKER-7f3a" + b"\x00" * 16)
            saved = yara_engine.yara
            yara_engine.yara = None
            try:
                res = yara_engine.YaraManager(tmp).scan_binary(sample)
            finally:
                yara_engine.yara = saved
            self.assertEqual(res["engine"], "builtin-fallback")
            self.assertEqual(res["match_count"], 1)
            self.assertEqual(res["matches"][0]["rule"], "SandAnalyzeProbe")


class TestBlueprintsTasksAndFuzzing(unittest.TestCase):
    def test_modular_blueprints_and_background_task_queue(self) -> None:
        client = admin_client()
        self.assertEqual(client.get("/api/status").status_code, 200)
        self.assertEqual(client.get("/api/tasks").status_code, 200)
        self.assertEqual(client.get("/api/yara/rules").status_code, 200)
        self.assertEqual(client.get("/api/cases").status_code, 200)

        # Submit a background carving task against a temporary sample in uploads/
        sample_name = f"_unit_task_test_{os.getpid()}.raw"
        sample_path = os.path.join(web_app.manager.uploads_dir, sample_name)
        os.makedirs(web_app.manager.uploads_dir, exist_ok=True)
        try:
            with open(sample_path, "wb") as f:
                f.write(b"\x00" * 512 + b"%PDF-1.7\n1 0 obj << >> endobj\n%%EOF\n")
            r = client.post("/api/tasks", json={"kind": "carve", "filename": sample_name, "max_mb": 4})
            self.assertEqual(r.status_code, 202)
            tid = json.loads(r.data)["id"]
            for _ in range(40):
                d = json.loads(client.get(f"/api/tasks/{tid}").data)
                if d["status"] in ("completed", "failed"):
                    break
                time.sleep(0.05)
            self.assertEqual(d["status"], "completed")
            self.assertIn("PDF Document", d["result"]["by_kind"])
        finally:
            if os.path.exists(sample_path):
                os.remove(sample_path)

    def test_malformed_input_fuzz_resilience(self) -> None:
        """Feed truncated, mutated, and random inputs into all new binary parsers to ensure zero unhandled crashes."""
        rng = random.Random(1337)
        samples = [
            b"",
            b"\x00" * 64,
            b"EVF\x09\x0d\x0a\xff\x00" + rng.randbytes(120),
            b"QFI\xfb" + struct.pack(">I", 3) + rng.randbytes(120),
            b"vhdxfile" + rng.randbytes(256),
            b"KDMV" + rng.randbytes(120),
            b"regf" + rng.randbytes(5000),
            b"\xd4\xc3\xb2\xa1" + rng.randbytes(300),
            b"\x0a\x0d\x0d\x0a" + rng.randbytes(300),
            b"\x00\x00\x00\x00\xef\xcd\xab\x89" + rng.randbytes(600),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, payload in enumerate(samples):
                p = os.path.join(tmp, f"fuzz_{idx}.bin")
                with open(p, "wb") as f:
                    f.write(payload)
                # Every detector must never crash
                detect_disk_container(p)
                detect_mbr_image(p)
                detect_windows_artifact(p)
                # Parsers must either succeed or raise ValueError (never IndexError / struct.error / ZeroDivisionError)
                for fn in (
                    lambda path=p: open_disk_image(path).close(),
                    lambda path=p: analyze_mbr_image(path),
                    lambda path=p: browse_disk_partition(path, 0),
                    lambda path=p: analyze_windows_artifact(path),
                    lambda path=p: analyze_pcap_file(path),
                ):
                    try:
                        fn()
                    except (ValueError, OSError):
                        pass


if __name__ == "__main__":
    unittest.main()
