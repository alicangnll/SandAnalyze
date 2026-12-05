"""Pure-Python, Zero-Keyword Windows DFIR Artifact & Standalone Registry Hive Engine.

Supports:
1. Standalone Windows Registry Hive (`regf` + `hbin` `nk`/`vk` cell tree parser)
   - Automatic Shimcache (`AppCompatCache`) extraction from `SYSTEM` hives
   - Automatic Amcache (`InventoryApplicationFile` / `File`) extraction from `Amcache.hve`
   - Automatic Shellbags (`BagMRU` SHITEMID) extraction from `UsrClass.dat` / `NTUSER.DAT`
2. NTFS `$MFT` (1024-byte `FILE0` records, deleted files, ADS, mathematical Timestomping detection)
3. Windows Prefetch (`.pf`: SCCA v17/v23/v26/v30 + MAM\\x04 compressed header)
4. Windows Shortcut (`.lnk`: MS-SHLLINK target path, arguments, MAC timestamps)
5. Windows Event Log (`.evtx`: `ElfFile` header, `ElfChnk` chunks, `0x2a2a` event records & timestamps)
6. NTFS USN Change Journal (`$UsnJrnl:$J`: `USN_RECORD_V2` & `USN_RECORD_V3` with reason bitmask)
7. Windows JumpLists (`.automaticDestinations-ms` OLE2 + `DestList` & `.customDestinations-ms`)
8. Windows SRUM (`SRUDB.dat` ESE database header, SRUM provider GUIDs, `SruDbIdMapTable` apps/SIDs)
9. Standalone AppCompatCache / Shimcache raw binary blobs
"""

from __future__ import annotations

import datetime
import os
import re
import struct
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE


def _filetime_to_iso(ft: int) -> str:
    if ft < 116444736000000000 or ft > 200000000000000000:
        return ""
    try:
        unix_ts = (ft - 116444736000000000) / 10_000_000.0
        return datetime.datetime.fromtimestamp(unix_ts, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


_LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
_OLE2_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"


def _looks_like_usn_journal(path: str, head: bytes) -> bool:
    bname = os.path.basename(path).lower()
    if "$usnjrnl" in bname or bname.endswith((".usn", ".usnjrnl", "$j")):
        return True
    # Check if first non-zero region starts with a valid USN_RECORD_V2/V3
    pos = 0
    while pos + 60 <= len(head):
        if head[pos : pos + 4] == b"\x00\x00\x00\x00":
            pos += 8
            continue
        rlen, maj_v, min_v = struct.unpack_from("<IHH", head, pos)
        if 60 <= rlen <= 1024 and maj_v in (2, 3) and min_v == 0:
            fn_len, fn_off = struct.unpack_from("<HH", head, pos + (56 if maj_v == 2 else 72))
            if fn_off in (60, 76) and 2 <= fn_len <= 512 and fn_off + fn_len <= rlen:
                return True
        break
    return False


def detect_windows_artifact(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect standalone Windows DFIR artifacts by exact binary header magic."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
        except OSError:
            head = b""
    ext = os.path.splitext(path)[1].lower()
    bname = os.path.basename(path).lower()
    if len(head) >= 4 and head[:4] == b"regf":
        return {"is_win_artifact": True, "kind": "regf", "format": "Windows Registry Hive (regf)"}
    if len(head) >= 8 and head[:8] == b"ElfFile\x00":
        return {"is_win_artifact": True, "kind": "evtx", "format": "Windows Event Log (.evtx)"}
    if len(head) >= 20 and head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == _LNK_CLSID:
        return {"is_win_artifact": True, "kind": "lnk", "format": "Windows Shortcut (.lnk)"}
    if len(head) >= 8 and (head[4:8] == b"SCCA" or head[:4] == b"MAM\x04"):
        return {"is_win_artifact": True, "kind": "prefetch", "format": "Windows Prefetch (.pf)"}
    if len(head) >= 48 and head[:4] == b"FILE" and (bname.startswith(("$mft", "mft")) or ext == ".mft" or struct.unpack_from("<H", head, 4)[0] in (42, 48)):
        return {"is_win_artifact": True, "kind": "mft", "format": "NTFS Master File Table ($MFT)"}
    if ext in (".automaticdestinations-ms", ".customdestinations-ms"):
        return {"is_win_artifact": True, "kind": "jumplist", "format": f"Windows JumpList ({ext})"}
    if len(head) >= 8 and head[4:8] == b"\xef\xcd\xab\x89":
        return {"is_win_artifact": True, "kind": "srum", "format": "Windows SRUM / ESE Database (SRUDB.dat)"}
    if len(head) >= 56 and (head[0:4] in (b"\xee\x0f\xdc\xba", b"\xfe\x0f\xdc\xba") or head[48:52] == b"10ts" or head[52:56] == b"10ts" or head[0:4] == b"10ts"):
        return {"is_win_artifact": True, "kind": "shimcache", "format": "Windows Shimcache (AppCompatCache)"}
    if len(head) >= 64 and _looks_like_usn_journal(path, head):
        return {"is_win_artifact": True, "kind": "usnjrnl", "format": "NTFS USN Change Journal ($UsnJrnl:$J)"}
    return {"is_win_artifact": False, "kind": "", "format": ""}


# ---------------------------------------------------------------------------
# 1. Standalone Windows Registry Hive (`regf` / `hbin` `nk` & `vk` parser)
# ---------------------------------------------------------------------------
_REG_TYPES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY",
    4: "REG_DWORD", 5: "REG_DWORD_BE", 6: "REG_LINK", 7: "REG_MULTI_SZ", 11: "REG_QWORD",
}


def _decode_reg_value(vtype: int, raw: bytes) -> str:
    if vtype in (1, 2):
        return raw.decode("utf-16le", errors="ignore").rstrip("\x00")
    if vtype == 7:
        return " | ".join(s for s in raw.decode("utf-16le", errors="ignore").split("\x00") if s)
    if vtype == 4 and len(raw) >= 4:
        val = struct.unpack_from("<I", raw, 0)[0]
        return f"{val} (0x{val:x})"
    if vtype == 11 and len(raw) >= 8:
        val = struct.unpack_from("<Q", raw, 0)[0]
        return f"{val} (0x{val:x})"
    return raw[:64].hex() + ("..." if len(raw) > 64 else "")


def _dos_dt_to_iso(dos_date: int, dos_time: int) -> str:
    if not dos_date:
        return ""
    y = ((dos_date >> 9) & 0x7F) + 1980
    m = max(1, min(12, (dos_date >> 5) & 0x0F))
    d = max(1, min(31, dos_date & 0x1F))
    hh = min(23, (dos_time >> 11) & 0x1F)
    mm = min(59, (dos_time >> 5) & 0x3F)
    ss = min(59, (dos_time & 0x1F) * 2)
    return f"{y:04d}-{m:02d}-{d:02d} {hh:02d}:{mm:02d}:{ss:02d} UTC"


def _parse_shimcache_blob(raw: bytes, max_entries: int = 300) -> list[dict[str, Any]]:
    """Parse Windows 10/11 (`10ts`) and Windows 7/8 (`0xbadc0fee`/`00ts`) AppCompatCache binary blobs."""
    entries: list[dict[str, Any]] = []
    if len(raw) < 16:
        return entries

    # Windows 10/11 Creators+ format: repeated `10ts` (0x73743031) records
    idx10 = raw.find(b"10ts")
    if idx10 != -1 and idx10 <= 128:
        pos = idx10
        while pos + 14 <= len(raw) and len(entries) < max_entries:
            if raw[pos : pos + 4] != b"10ts":
                nxt = raw.find(b"10ts", pos + 1)
                if nxt == -1:
                    break
                pos = nxt
                continue
            _sig, _unk, data_len = struct.unpack_from("<4sII", raw, pos)
            rec_start = pos + 12
            if rec_start + 2 > len(raw):
                break
            path_len = struct.unpack_from("<H", raw, rec_start)[0]
            p_end = rec_start + 2 + path_len
            if path_len == 0 or p_end + 8 > len(raw):
                pos += 12 + max(data_len, 4)
                continue
            path_str = raw[rec_start + 2 : p_end].decode("utf-16le", errors="ignore").rstrip("\x00")
            lm_ft = struct.unpack_from("<Q", raw, p_end)[0]
            entries.append({
                "index": len(entries) + 1,
                "path": path_str,
                "last_modified_utc": _filetime_to_iso(lm_ft),
                "format": "Win10/11 (10ts)",
            })
            step = 12 + data_len if data_len >= path_len + 10 else (p_end + 12 - pos)
            pos += max(step, 16)
        return entries

    # Windows 7 (0xbadc0fee) 64-bit / 32-bit
    if struct.unpack_from("<I", raw, 0)[0] == 0xBADC0FEE and len(raw) >= 128:
        count = min(struct.unpack_from("<I", raw, 4)[0], max_entries)
        # 64-bit entry = 48 bytes (USHORT len, USHORT maxlen, DWORD pad, QWORD path_off, QWORD mod_time, DWORD flags, DWORD unk, QWORD blob_sz, QWORD blob_off)
        pos = 128
        for _ in range(count):
            if pos + 48 > len(raw):
                break
            plen, _pmax = struct.unpack_from("<HH", raw, pos)
            poff, lm_ft = struct.unpack_from("<QQ", raw, pos + 8)
            if 0 < plen <= 1024 and 0 < poff and poff + plen <= len(raw):
                pstr = raw[poff : poff + plen].decode("utf-16le", errors="ignore").rstrip("\x00")
                entries.append({
                    "index": len(entries) + 1,
                    "path": pstr,
                    "last_modified_utc": _filetime_to_iso(lm_ft),
                    "format": "Win7 (0xbadc0fee)",
                })
            pos += 48
    return entries


def _parse_shellbag_item(raw: bytes) -> dict[str, Any] | None:
    """Decode a Windows Shell Item (SHITEMID) stored inside BagMRU registry values."""
    if len(raw) < 4:
        return None
    item_sz = struct.unpack_from("<H", raw, 0)[0]
    if item_sz < 4 or item_sz > len(raw):
        item_sz = len(raw)
    body = raw[:item_sz]
    itype = body[2]
    name = ""
    modified_utc = ""
    kind = f"0x{itype:02x}"

    if itype == 0x1F and len(body) >= 20:
        import uuid as _uuid

        kind = "RootFolder"
        name = "{" + str(_uuid.UUID(bytes_le=body[4:20])).upper() + "}"
    elif (itype & 0x70) == 0x20 and len(body) >= 6:
        kind = "Volume"
        name = body[3:].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
    elif (itype & 0x70) == 0x30 and len(body) >= 14:
        kind = "Folder" if (itype & 0x01) else "File"
        mdate, mtime = struct.unpack_from("<HH", body, 8)
        modified_utc = _dos_dt_to_iso(mdate, mtime)
        short_raw = body[14:].split(b"\x00", 1)[0]
        name = short_raw.decode("latin-1", errors="ignore").strip()
        # Look for 0xBEEF0004 Unicode long-name extension block
        beef = body.find(b"\x04\x00\xef\xbe")
        if beef != -1 and beef >= 4:
            ext_ver = struct.unpack_from("<H", body, beef - 2)[0]
            # Primary name UTF-16LE follows header (usually +42 for v8/v9, +38 for v7, +16 for v3)
            u_off = beef + (40 if ext_ver >= 8 else (36 if ext_ver == 7 else 16))
            if u_off < len(body) - 4:
                long_cand = body[u_off:].decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
                if long_cand and all(0x20 <= ord(c) < 0xFFFE for c in long_cand[:60]):
                    name = long_cand
    else:
        # Fallback: scan for printable UTF-16LE or ASCII path token inside shell item
        m16 = re.search(rb"(?:[\x20-\x7e]\x00){3,120}", body[3:])
        if m16:
            name = m16.group(0).decode("utf-16le", errors="ignore").strip()
        else:
            ma = re.search(rb"[\x20-\x7e]{3,80}", body[3:])
            if ma:
                name = ma.group(0).decode("ascii", errors="ignore").strip()

    if not name:
        return None
    return {"type": kind, "name": name[:200], "modified_utc": modified_utc}


def _parse_regf_hive(path: str, max_keys: int = 400) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 32 * 1024 * 1024))
    if len(data) < 0x1000 or data[:4] != b"regf":
        raise ValueError("Invalid regf Registry Hive header")

    lw_ft = struct.unpack_from("<Q", data, 0x0C)[0]
    maj_v, min_v = struct.unpack_from("<II", data, 0x14)
    root_cell_off = struct.unpack_from("<I", data, 0x24)[0]
    bins_size = struct.unpack_from("<I", data, 0x28)[0]
    hive_name = data[0x30:0x70].decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()

    hbin_base = 0x1000
    keys: list[dict[str, Any]] = []
    shimcache_entries: list[dict[str, Any]] = []
    amcache_entries: list[dict[str, Any]] = []
    shellbags: list[dict[str, Any]] = []
    visited: set[int] = set()

    def _read_cell(rel_off: int) -> bytes | None:
        if rel_off == 0xFFFFFFFF or rel_off > len(data) - hbin_base - 8:
            return None
        abs_off = hbin_base + rel_off
        sz = struct.unpack_from("<i", data, abs_off)[0]
        c_len = abs(sz)
        if c_len < 8 or abs_off + c_len > len(data):
            return None
        return data[abs_off + 4 : abs_off + c_len]

    def _read_vk_with_raw(vk_off: int) -> tuple[dict[str, Any], bytes] | None:
        cell = _read_cell(vk_off)
        if not cell or len(cell) < 20 or cell[:2] != b"vk":
            return None
        nlen, dlen, doff, vtype, flags = struct.unpack_from("<HIIIH", cell, 2)
        raw_n = cell[20 : 20 + nlen]
        vname = raw_n.decode("ascii" if (flags & 1) else "utf-16le", errors="ignore") if nlen else "(Default)"
        inline = bool(dlen & 0x80000000)
        real_len = dlen & 0x7FFFFFFF
        if inline:
            raw_val = struct.pack("<I", doff)[:real_len]
        else:
            dcell = _read_cell(doff)
            raw_val = dcell[:real_len] if dcell else b""
        return (
            {
                "name": vname,
                "type": _REG_TYPES.get(vtype, f"0x{vtype:x}"),
                "value": _decode_reg_value(vtype, raw_val)[:240],
                "size": real_len,
            },
            raw_val,
        )

    list_visited: set[int] = set()

    def _iter_subkeys(list_off: int) -> list[int]:
        # Index records can point at each other: visit each list cell once and bound the total work.
        if list_off in list_visited or len(list_visited) > 4096:
            return []
        list_visited.add(list_off)
        cell = _read_cell(list_off)
        if not cell or len(cell) < 4:
            return []
        sig = cell[:2]
        cnt = struct.unpack_from("<H", cell, 2)[0]
        out: list[int] = []
        if sig in (b"lf", b"lh"):
            for i in range(min(cnt, (len(cell) - 4) // 8)):
                out.append(struct.unpack_from("<I", cell, 4 + i * 8)[0])
        elif sig == b"li":
            for i in range(min(cnt, (len(cell) - 4) // 4)):
                out.append(struct.unpack_from("<I", cell, 4 + i * 4)[0])
        elif sig == b"ri":
            for i in range(min(cnt, (len(cell) - 4) // 4)):
                sub_list = struct.unpack_from("<I", cell, 4 + i * 4)[0]
                out.extend(_iter_subkeys(sub_list))
        return out

    def _walk_nk(nk_off: int, parent_path: str, depth: int) -> None:
        if nk_off in visited or len(keys) >= max_keys or depth > 14:
            return
        visited.add(nk_off)
        cell = _read_cell(nk_off)
        if not cell or len(cell) < 76 or cell[:2] != b"nk":
            return
        flags = struct.unpack_from("<H", cell, 2)[0]
        ts = struct.unpack_from("<Q", cell, 4)[0]
        sub_cnt = struct.unpack_from("<I", cell, 20)[0]
        sub_list_off = struct.unpack_from("<I", cell, 28)[0]
        val_cnt = struct.unpack_from("<I", cell, 36)[0]
        val_list_off = struct.unpack_from("<I", cell, 40)[0]
        name_len = struct.unpack_from("<H", cell, 72)[0]
        raw_name = cell[76 : 76 + name_len]
        kname = raw_name.decode("ascii" if (flags & 0x20) else "utf-16le", errors="ignore").strip() or "(root)"
        full_path = f"{parent_path}\\{kname}" if parent_path else kname
        last_write_iso = _filetime_to_iso(ts)
        low_path = full_path.lower()

        vals: list[dict[str, Any]] = []
        val_map: dict[str, str] = {}
        if val_cnt > 0 and val_list_off != 0xFFFFFFFF:
            vlist = _read_cell(val_list_off)
            if vlist:
                for i in range(min(val_cnt, 64, len(vlist) // 4)):
                    v_off = struct.unpack_from("<I", vlist, i * 4)[0]
                    pair = _read_vk_with_raw(v_off)
                    if pair:
                        vk, raw_val = pair
                        vals.append(vk)
                        val_map[vk["name"].lower()] = vk["value"]
                        # Automatic Shimcache extraction
                        if vk["name"].lower() == "appcompatcache" and len(raw_val) >= 32 and not shimcache_entries:
                            shimcache_entries.extend(_parse_shimcache_blob(raw_val))
                        # Automatic Shellbags extraction from BagMRU numeric values
                        if "\\bagmru" in low_path and vk["name"].isdigit() and vk["type"] == "REG_BINARY" and len(shellbags) < 250:
                            sb = _parse_shellbag_item(raw_val)
                            if sb:
                                sb["key_path"] = full_path
                                sb["slot"] = vk["name"]
                                sb["key_last_write_utc"] = last_write_iso
                                shellbags.append(sb)

        # Automatic Amcache InventoryApplicationFile / File extraction
        if ("\\inventoryapplicationfile\\" in low_path or "\\root\\file\\" in low_path) and val_map and len(amcache_entries) < 250:
            am_path = val_map.get("lowercaselongpath") or val_map.get("15") or ""
            am_sha1 = (val_map.get("fileid") or val_map.get("101") or "").lstrip("0")
            if am_path or am_sha1:
                amcache_entries.append({
                    "path": am_path or kname,
                    "sha1": am_sha1,
                    "publisher": val_map.get("publisher") or val_map.get("1") or "",
                    "version": val_map.get("version") or val_map.get("5") or "",
                    "link_date": val_map.get("linkdate") or "",
                    "size": val_map.get("size") or val_map.get("6") or "",
                    "last_write_utc": last_write_iso,
                })

        keys.append({
            "path": full_path,
            "name": kname,
            "depth": depth,
            "last_write_utc": last_write_iso,
            "subkey_count": sub_cnt,
            "values": vals,
            "offset": f"0x{hbin_base + nk_off:x}",
        })

        if sub_cnt > 0 and sub_list_off != 0xFFFFFFFF:
            for sk_off in _iter_subkeys(sub_list_off)[:64]:
                _walk_nk(sk_off, full_path, depth + 1)

    _walk_nk(root_cell_off, "", 0)

    detected_sub = []
    if shimcache_entries:
        detected_sub.append(f"Shimcache ({len(shimcache_entries)})")
    if amcache_entries:
        detected_sub.append(f"Amcache ({len(amcache_entries)})")
    if shellbags:
        detected_sub.append(f"Shellbags ({len(shellbags)})")

    return {
        "kind": "regf",
        "format": "Windows Registry Hive (regf)" + (f" — {', '.join(detected_sub)}" if detected_sub else ""),
        "meta": {
            "hive_name": hive_name or os.path.basename(path),
            "version": f"{maj_v}.{min_v}",
            "last_write_utc": _filetime_to_iso(lw_ft),
            "hive_bins_size": bins_size,
            "root_offset": f"0x{hbin_base + root_cell_off:x}",
        },
        "keys": keys,
        "shimcache": shimcache_entries,
        "amcache": amcache_entries,
        "shellbags": shellbags,
        "anomalies": [],
        "summary": {
            "key_count": len(keys),
            "value_count": sum(len(k["values"]) for k in keys),
            "shimcache_count": len(shimcache_entries),
            "amcache_count": len(amcache_entries),
            "shellbag_count": len(shellbags),
        },
    }


# ---------------------------------------------------------------------------
# 2. NTFS `$MFT` Parser (with Mathematical Timestomping & ADS detection)
# ---------------------------------------------------------------------------
def _parse_mft(path: str, max_records: int = 500) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    records: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    deleted_cnt = 0
    ads_cnt = 0
    timestomp_cnt = 0

    with open(path, "rb") as f:
        rec_idx = 0
        while rec_idx < max_records:
            raw = f.read(1024)
            if len(raw) < 1024:
                break
            if raw[:4] != b"FILE":
                rec_idx += 1
                continue
            attr_off = struct.unpack_from("<H", raw, 20)[0]
            flags = struct.unpack_from("<H", raw, 22)[0]
            in_use = bool(flags & 0x01)
            is_dir = bool(flags & 0x02)

            si_created = si_modified = 0
            fn_created = fn_modified = 0
            fname = ""
            ads_names: list[str] = []
            data_size = 0

            pos = attr_off
            while 0x28 <= pos <= 1008:
                atype = struct.unpack_from("<I", raw, pos)[0]
                if atype == 0xFFFFFFFF or atype == 0:
                    break
                alen = struct.unpack_from("<I", raw, pos + 4)[0]
                if alen < 16 or pos + alen > 1024:
                    break
                non_res = raw[pos + 8]
                nlen = raw[pos + 9]
                noff = struct.unpack_from("<H", raw, pos + 10)[0]
                attr_name = ""
                if nlen > 0 and pos + noff + nlen * 2 <= pos + alen:
                    attr_name = raw[pos + noff : pos + noff + nlen * 2].decode("utf-16le", errors="ignore")

                if atype == 0x10 and non_res == 0:  # $STANDARD_INFORMATION
                    val_off = struct.unpack_from("<H", raw, pos + 20)[0]
                    vo = pos + val_off
                    if vo + 32 <= pos + alen:
                        si_created, si_modified = struct.unpack_from("<QQ", raw, vo)
                elif atype == 0x30 and non_res == 0:  # $FILE_NAME
                    val_off = struct.unpack_from("<H", raw, pos + 20)[0]
                    vo = pos + val_off
                    if vo + 66 <= pos + alen:
                        fn_created, fn_modified = struct.unpack_from("<QQ", raw, vo + 8)
                        fn_len = raw[vo + 64]
                        ns = raw[vo + 65]
                        cand = raw[vo + 66 : vo + 66 + fn_len * 2].decode("utf-16le", errors="ignore")
                        if cand and (not fname or ns != 2):  # prefer Win32 over DOS 8.3
                            fname = cand
                elif atype == 0x80:  # $DATA
                    if attr_name:
                        ads_names.append(attr_name)
                    if non_res == 0:
                        data_size = struct.unpack_from("<I", raw, pos + 16)[0]
                    elif pos + 56 <= pos + alen:
                        data_size = struct.unpack_from("<Q", raw, pos + 48)[0]
                pos += alen

            if fname:
                # Mathematical Timestomping detection (ZERO keywords!):
                # 1) $SI.Created earlier than $FN.Created by > 1 second
                # 2) $SI.Created has exact zeroed sub-second ticks (% 10_000_000 == 0) while $FN.Created does not
                ts_flag = ""
                if si_created > 0 and fn_created > 0:
                    if si_created + 10_000_000 < fn_created:
                        ts_flag = "$SI.Created < $FN.Created (Timestomped)"
                    elif (si_created % 10_000_000 == 0) and (fn_created % 10_000_000 != 0):
                        ts_flag = "Zeroed sub-second $SI ticks (Timestomped)"
                if not in_use:
                    deleted_cnt += 1
                if ads_names:
                    ads_cnt += len(ads_names)
                if ts_flag:
                    timestomp_cnt += 1
                records.append({
                    "entry": rec_idx,
                    "name": fname,
                    "is_dir": is_dir,
                    "deleted": not in_use,
                    "size": data_size,
                    "si_created": _filetime_to_iso(si_created),
                    "si_modified": _filetime_to_iso(si_modified),
                    "fn_created": _filetime_to_iso(fn_created),
                    "ads": ads_names,
                    "timestomp": ts_flag,
                })
            rec_idx += 1

    if timestomp_cnt:
        anomalies.append({
            "severity": "high",
            "category": "ntfs_timestomping",
            "title": f"Timestomping Detected in {timestomp_cnt} MFT Record(s)",
            "detail": "$STANDARD_INFORMATION timestamps precede $FILE_NAME or contain zeroed sub-second ticks (anti-forensics).",
        })
    if ads_cnt:
        anomalies.append({
            "severity": "medium",
            "category": "ntfs_ads",
            "title": f"{ads_cnt} Alternate Data Stream(s) (ADS) Found",
            "detail": "Named $DATA streams attached to NTFS files can conceal hidden payloads or Zone.Identifier metadata.",
        })
    if deleted_cnt:
        anomalies.append({
            "severity": "info",
            "category": "ntfs_deleted",
            "title": f"{deleted_cnt} Deleted MFT Record(s) Present",
            "detail": "Unallocated FILE0 records recovered from $MFT.",
        })

    return {
        "kind": "mft",
        "format": "NTFS Master File Table ($MFT)",
        "meta": {"file_size": file_size, "records_parsed": len(records)},
        "records": records,
        "anomalies": anomalies,
        "summary": {"record_count": len(records), "deleted_count": deleted_cnt, "ads_count": ads_cnt, "timestomp_count": timestomp_cnt},
    }


# ---------------------------------------------------------------------------
# 3. Windows Prefetch (`.pf`) Parser
# ---------------------------------------------------------------------------
def _parse_prefetch(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 4 * 1024 * 1024))
    if data[:4] == b"MAM\x04":
        uncomp_sz = struct.unpack_from("<I", data, 4)[0]
        return {
            "kind": "prefetch",
            "format": "Windows 10/11 Compressed Prefetch (MAM)",
            "meta": {"compressed": True, "uncompressed_size": uncomp_sz, "filename": os.path.basename(path)},
            "records": [],
            "anomalies": [],
            "summary": {"run_count": 0, "file_refs": 0},
        }
    ver = struct.unpack_from("<I", data, 0)[0]
    exe_name = data[16:76].decode("utf-16le", errors="ignore").split("\x00", 1)[0].strip()
    pf_hash = f"0x{struct.unpack_from('<I', data, 76)[0]:08x}"
    str_off, str_len = struct.unpack_from("<II", data, 100)
    run_times: list[str] = []
    run_count = 0
    if ver == 17 and len(data) >= 148:
        run_times = [_filetime_to_iso(struct.unpack_from("<Q", data, 120)[0])]
        run_count = struct.unpack_from("<I", data, 144)[0]
    elif ver == 23 and len(data) >= 156:
        run_times = [_filetime_to_iso(struct.unpack_from("<Q", data, 128)[0])]
        run_count = struct.unpack_from("<I", data, 152)[0]
    elif ver in (26, 30) and len(data) >= 212:
        for i in range(8):
            ts = _filetime_to_iso(struct.unpack_from("<Q", data, 128 + i * 8)[0])
            if ts:
                run_times.append(ts)
        run_count = struct.unpack_from("<I", data, 200 if ver == 30 else 208)[0]

    file_refs: list[str] = []
    if 0 < str_off < len(data) and str_len > 0:
        raw_s = data[str_off : min(len(data), str_off + str_len)]
        file_refs = [s for s in raw_s.decode("utf-16le", errors="ignore").split("\x00") if s][:120]

    return {
        "kind": "prefetch",
        "format": f"Windows Prefetch (SCCA v{ver})",
        "meta": {
            "executable": exe_name,
            "prefetch_hash": pf_hash,
            "version": ver,
            "run_count": run_count,
            "last_run_times": [t for t in run_times if t],
        },
        "file_refs": file_refs,
        "anomalies": [],
        "summary": {"run_count": run_count, "file_refs": len(file_refs)},
    }


# ---------------------------------------------------------------------------
# 4. Windows Shortcut (`.lnk` — MS-SHLLINK) Parser
# ---------------------------------------------------------------------------
def _parse_lnk_bytes(data: bytes) -> dict[str, Any]:
    """Parse an in-memory MS-SHLLINK (.lnk) binary structure."""
    if len(data) < 76 or data[:4] != b"\x4c\x00\x00\x00":
        raise ValueError("Invalid LNK header")
    link_flags, _file_attrs = struct.unpack_from("<II", data, 20)
    c_ft, a_ft, w_ft = struct.unpack_from("<QQQ", data, 28)
    target_size = struct.unpack_from("<I", data, 52)[0]

    pos = 76
    if link_flags & 0x01 and pos + 2 <= len(data):  # HasLinkTargetIDList
        id_sz = struct.unpack_from("<H", data, pos)[0]
        pos += 2 + id_sz

    local_base_path = ""
    if link_flags & 0x02 and pos + 28 <= len(data):  # HasLinkInfo
        li_sz = struct.unpack_from("<I", data, pos)[0]
        lb_off = struct.unpack_from("<I", data, pos + 16)[0]
        if 0 < lb_off < li_sz and pos + lb_off < len(data):
            local_base_path = data[pos + lb_off : pos + li_sz].split(b"\x00", 1)[0].decode("latin-1", errors="ignore")
        pos += li_sz

    is_unicode = bool(link_flags & 0x80)
    str_fields: dict[str, str] = {}
    for bit, fname in ((0x04, "name"), (0x08, "relative_path"), (0x10, "working_dir"), (0x20, "arguments"), (0x40, "icon_location")):
        if (link_flags & bit) and pos + 2 <= len(data):
            cc = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            blen = cc * 2 if is_unicode else cc
            raw_s = data[pos : pos + blen]
            pos += blen
            str_fields[fname] = raw_s.decode("utf-16le" if is_unicode else "latin-1", errors="ignore")

    anomalies: list[dict[str, str]] = []
    args = str_fields.get("arguments", "")
    if len(args) >= 120:
        anomalies.append({
            "severity": "high",
            "category": "lnk_long_arguments",
            "title": f"Unusually Long LNK Command-Line Arguments ({len(args)} chars)",
            "detail": args[:180],
        })

    return {
        "target_path": local_base_path or str_fields.get("relative_path", "—"),
        "working_dir": str_fields.get("working_dir", ""),
        "arguments": args,
        "icon_location": str_fields.get("icon_location", ""),
        "target_size": target_size,
        "created_utc": _filetime_to_iso(c_ft),
        "accessed_utc": _filetime_to_iso(a_ft),
        "written_utc": _filetime_to_iso(w_ft),
        "anomalies": anomalies,
    }


def _parse_lnk(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 1024 * 1024))
    parsed = _parse_lnk_bytes(data)
    anomalies = parsed.pop("anomalies")
    return {
        "kind": "lnk",
        "format": "Windows Shortcut (.lnk)",
        "meta": parsed,
        "anomalies": anomalies,
        "summary": {"has_arguments": bool(parsed.get("arguments")), "anomaly_count": len(anomalies)},
    }


# ---------------------------------------------------------------------------
# 5. Windows Event Log (`.evtx` — ElfFile / ElfChnk) Parser
# ---------------------------------------------------------------------------
def _parse_evtx(path: str, max_events: int = 250) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    events: list[dict[str, Any]] = []
    chunk_count = 0

    with open(path, "rb") as f:
        hdr = f.read(4096)
        num_chunks = struct.unpack_from("<H", hdr, 42)[0] if len(hdr) >= 44 else 0
        while len(events) < max_events:
            chunk = f.read(65536)
            if len(chunk) < 512:
                break
            if chunk[:8] != b"ElfChnk\x00":
                continue
            chunk_count += 1
            pos = 512
            while pos + 24 <= len(chunk) and len(events) < max_events:
                if chunk[pos : pos + 4] != b"\x2a\x2a\x00\x00":
                    break
                rec_sz = struct.unpack_from("<I", chunk, pos + 4)[0]
                if rec_sz < 28 or pos + rec_sz > len(chunk):
                    break
                rec_id, ts_ft = struct.unpack_from("<QQ", chunk, pos + 8)
                body = chunk[pos + 24 : pos + rec_sz - 4]
                # Recover printable UTF-16LE tokens from BinXML payload
                strs = [
                    m.group(0).decode("utf-16le", errors="ignore").strip()
                    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){3,120}", body)
                ]
                events.append({
                    "record_id": rec_id,
                    "timestamp_utc": _filetime_to_iso(ts_ft),
                    "size": rec_sz,
                    "fields": strs[:12],
                    "preview": " | ".join(strs[:6])[:200],
                })
                pos += rec_sz

    return {
        "kind": "evtx",
        "format": "Windows Event Log (.evtx)",
        "meta": {"file_size": file_size, "header_chunks": num_chunks, "chunks_parsed": chunk_count},
        "events": events,
        "anomalies": [],
        "summary": {"event_count": len(events), "chunk_count": chunk_count},
    }


# ---------------------------------------------------------------------------
# 6. NTFS USN Change Journal (`$UsnJrnl:$J` — USN_RECORD_V2 / V3)
# ---------------------------------------------------------------------------
_USN_REASONS = (
    (0x00000001, "DATA_OVERWRITE"),
    (0x00000002, "DATA_EXTEND"),
    (0x00000004, "DATA_TRUNCATION"),
    (0x00000010, "NAMED_DATA_OVERWRITE"),
    (0x00000020, "NAMED_DATA_EXTEND"),
    (0x00000100, "FILE_CREATE"),
    (0x00000200, "FILE_DELETE"),
    (0x00000400, "EA_CHANGE"),
    (0x00000800, "SECURITY_CHANGE"),
    (0x00001000, "RENAME_OLD_NAME"),
    (0x00002000, "RENAME_NEW_NAME"),
    (0x00008000, "BASIC_INFO_CHANGE"),
    (0x00020000, "ENCRYPTION_CHANGE"),
    (0x80000000, "CLOSE"),
)


def _decode_usn_reasons(mask: int) -> list[str]:
    return [name for bit, name in _USN_REASONS if mask & bit]


def _parse_usn_journal(path: str, max_records: int = 500) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    records: list[dict[str, Any]] = []
    delete_cnt = 0
    rename_cnt = 0
    with open(path, "rb") as f:
        data = f.read(min(file_size, 32 * 1024 * 1024))

    pos = 0
    n = len(data)
    while pos + 60 <= n and len(records) < max_records:
        # Skip sparse zero padding (common at head of $UsnJrnl:$J)
        if data[pos : pos + 4] == b"\x00\x00\x00\x00":
            pos += 8
            continue
        rlen, maj_v, min_v = struct.unpack_from("<IHH", data, pos)
        if rlen < 60 or rlen > 2048 or pos + rlen > n or maj_v not in (2, 3) or min_v != 0:
            pos += 8
            continue
        if maj_v == 2:
            mft_ref, parent_ref, usn, ts_ft, reason = struct.unpack_from("<QQqQI", data, pos + 8)
            file_attrs, fn_len, fn_off = struct.unpack_from("<IHH", data, pos + 52)
        else:
            mft_ref = int.from_bytes(data[pos + 8 : pos + 16], "little")
            parent_ref = int.from_bytes(data[pos + 24 : pos + 32], "little")
            usn, ts_ft, reason = struct.unpack_from("<qQI", data, pos + 40)
            file_attrs, fn_len, fn_off = struct.unpack_from("<IHH", data, pos + 68)
        if fn_off < 56 or fn_off + fn_len > rlen or fn_len == 0:
            pos += 8
            continue
        fname = data[pos + fn_off : pos + fn_off + fn_len].decode("utf-16le", errors="ignore").rstrip("\x00")
        reasons = _decode_usn_reasons(reason)
        if reason & 0x00000200:
            delete_cnt += 1
        if reason & 0x00003000:
            rename_cnt += 1
        records.append({
            "usn": usn,
            "version": maj_v,
            "timestamp_utc": _filetime_to_iso(ts_ft),
            "filename": fname,
            "mft_entry": mft_ref & 0x0000FFFFFFFFFFFF,
            "parent_mft_entry": parent_ref & 0x0000FFFFFFFFFFFF,
            "reasons": reasons,
            "reason_hex": f"0x{reason:08x}",
            "is_dir": bool(file_attrs & 0x10),
        })
        pos += (rlen + 7) & ~7

    anomalies: list[dict[str, str]] = []
    if delete_cnt >= 25:
        anomalies.append({
            "severity": "medium",
            "category": "usn_mass_deletion",
            "title": f"High Volume of File Deletions in USN Journal ({delete_cnt})",
            "detail": "Bulk FILE_DELETE events may indicate anti-forensic cleanup or ransomware activity.",
        })

    return {
        "kind": "usnjrnl",
        "format": "NTFS USN Change Journal ($UsnJrnl:$J)",
        "meta": {"file_size": file_size, "records_parsed": len(records)},
        "records": records,
        "anomalies": anomalies,
        "summary": {
            "record_count": len(records),
            "delete_count": delete_cnt,
            "rename_count": rename_cnt,
            "anomaly_count": len(anomalies),
        },
    }


# ---------------------------------------------------------------------------
# 7. Windows JumpLists (.automaticDestinations-ms OLE2 & .customDestinations-ms)
# ---------------------------------------------------------------------------
_MAX_OLE2_STREAM_BYTES = 32 * 1024 * 1024  # combined size of the streams recovered from one compound file


def _read_ole2_streams(data: bytes) -> dict[str, bytes]:
    """Minimal pure-Python OLE2 Compound File Binary Format stream extractor."""
    streams: dict[str, bytes] = {}
    if len(data) < 512 or data[:8] != _OLE2_MAGIC:
        return streams
    sec_shift, mini_shift = struct.unpack_from("<HH", data, 30)
    sec_sz = 1 << (sec_shift if 9 <= sec_shift <= 12 else 9)
    mini_sz = 1 << (mini_shift if 3 <= mini_shift <= 9 else 6)
    dir_start, _tx, mini_cutoff, minifat_start, _minifat_cnt = struct.unpack_from("<IIIII", data, 48)
    difat = [struct.unpack_from("<I", data, 76 + i * 4)[0] for i in range(109)]

    def _sec_off(sid: int) -> int:
        return 512 + sid * sec_sz

    fat: list[int] = []
    for fid in difat:
        if fid >= 0xFFFFFFFC:
            continue
        off = _sec_off(fid)
        if off + sec_sz <= len(data):
            fat.extend(struct.unpack(f"<{sec_sz // 4}I", data[off : off + sec_sz]))

    def _read_chain(start_sid: int, max_len: int) -> bytes:
        out = bytearray()
        cur = start_sid
        seen: set[int] = set()
        while cur < 0xFFFFFFFA and cur not in seen and len(out) < max_len:
            seen.add(cur)
            off = _sec_off(cur)
            if off + sec_sz > len(data):
                break
            out.extend(data[off : off + sec_sz])
            cur = fat[cur] if cur < len(fat) else 0xFFFFFFFE
        return bytes(out[:max_len])

    dir_bytes = _read_chain(dir_start, 512 * 1024)
    minifat_raw = _read_chain(minifat_start, 256 * 1024) if minifat_start < 0xFFFFFFFA else b""
    minifat = list(struct.unpack(f"<{len(minifat_raw) // 4}I", minifat_raw[: (len(minifat_raw) // 4) * 4]))

    mini_stream = b""
    entries: list[tuple[str, int, int, int]] = []
    for off in range(0, len(dir_bytes) - 127, 128):
        ent = dir_bytes[off : off + 128]
        nlen = struct.unpack_from("<H", ent, 64)[0]
        etype = ent[66]
        if etype == 0 or nlen < 2 or nlen > 64:
            continue
        name = ent[: nlen - 2].decode("utf-16le", errors="ignore")
        s_sid = struct.unpack_from("<I", ent, 116)[0]
        s_sz = struct.unpack_from("<I", ent, 120)[0]
        if etype == 5:  # Root Entry holds mini stream
            mini_stream = _read_chain(s_sid, min(s_sz, 4 * 1024 * 1024))
        elif etype == 2:
            entries.append((name, s_sid, s_sz, etype))

    # Directory entries can all point at the same sectors: cap the combined output and read each chain once.
    budget = _MAX_OLE2_STREAM_BYTES
    seen_chains: set[tuple[int, int]] = set()
    for name, s_sid, s_sz, _et in entries[:4096]:
        if s_sz == 0 or s_sz > 4 * 1024 * 1024 or (s_sid, s_sz) in seen_chains or s_sz > budget:
            continue
        budget -= s_sz
        seen_chains.add((s_sid, s_sz))
        if s_sz < mini_cutoff and mini_stream:
            out = bytearray()
            cur = s_sid
            seen_m: set[int] = set()
            while cur < 0xFFFFFFFA and cur not in seen_m and len(out) < s_sz:
                seen_m.add(cur)
                mo = cur * mini_sz
                if mo + mini_sz > len(mini_stream):
                    break
                out.extend(mini_stream[mo : mo + mini_sz])
                cur = minifat[cur] if cur < len(minifat) else 0xFFFFFFFE
            streams[name] = bytes(out[:s_sz])
        else:
            streams[name] = _read_chain(s_sid, s_sz)
    return streams


def _parse_destlist(raw: bytes) -> list[dict[str, Any]]:
    """Parse JumpList DestList stream (Win7/8 v1 & Win10/11 v3/v4)."""
    entries: list[dict[str, Any]] = []
    if len(raw) < 32:
        return entries
    ver, total_entries = struct.unpack_from("<II", raw, 0)
    pos = 32
    hdr_sz = 130 if ver >= 3 else 114
    for _ in range(min(total_entries, 200)):
        if pos + hdr_sz > len(raw):
            break
        netbios = raw[pos + 72 : pos + 88].split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()
        entry_id = struct.unpack_from("<Q", raw, pos + 88)[0]
        last_ft = struct.unpack_from("<Q", raw, pos + 100)[0]
        pin_status = struct.unpack_from("<i", raw, pos + 108)[0]
        path_chars_off = pos + (128 if ver >= 3 else 112)
        if path_chars_off + 2 > len(raw):
            break
        cc = struct.unpack_from("<H", raw, path_chars_off)[0]
        str_start = path_chars_off + 2
        str_end = str_start + cc * 2
        if str_end > len(raw):
            break
        epath = raw[str_start:str_end].decode("utf-16le", errors="ignore").rstrip("\x00")
        entries.append({
            "entry_id": f"{entry_id:x}",
            "path": epath,
            "hostname": netbios,
            "last_access_utc": _filetime_to_iso(last_ft),
            "pinned": pin_status >= 0,
        })
        pos = str_end + (4 if ver >= 3 else 0)
    return entries


def _parse_jumplist(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 8 * 1024 * 1024))
    bname = os.path.basename(path)
    app_id = bname.split(".", 1)[0]
    entries: list[dict[str, Any]] = []
    destlist: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []

    if data[:8] == _OLE2_MAGIC:
        streams = _read_ole2_streams(data)
        if "DestList" in streams:
            destlist = _parse_destlist(streams["DestList"])
        for sname, sbytes in streams.items():
            if len(sbytes) >= 76 and sbytes[:4] == b"\x4c\x00\x00\x00" and sbytes[4:20] == _LNK_CLSID:
                try:
                    lnk = _parse_lnk_bytes(sbytes)
                    anomalies.extend(lnk.pop("anomalies"))
                    entries.append({"stream": sname, **lnk})
                except Exception:
                    pass
    else:
        # .customDestinations-ms: scan for embedded LNK headers
        marker = b"\x4c\x00\x00\x00" + _LNK_CLSID
        pos = 0
        idx = 0
        while idx < 100:
            hit = data.find(marker, pos)
            if hit == -1:
                break
            nxt = data.find(marker, hit + 20)
            chunk = data[hit : (nxt if nxt != -1 else len(data))]
            try:
                lnk = _parse_lnk_bytes(chunk)
                anomalies.extend(lnk.pop("anomalies"))
                entries.append({"stream": f"lnk_{idx}", **lnk})
            except Exception:
                pass
            idx += 1
            pos = hit + 20

    return {
        "kind": "jumplist",
        "format": f"Windows JumpList ({os.path.splitext(path)[1]})",
        "meta": {"app_id": app_id, "file_size": os.path.getsize(path), "ole2": data[:8] == _OLE2_MAGIC},
        "entries": entries,
        "destlist": destlist,
        "anomalies": anomalies,
        "summary": {
            "lnk_count": len(entries),
            "destlist_count": len(destlist),
            "anomaly_count": len(anomalies),
        },
    }


# ---------------------------------------------------------------------------
# 8. Windows SRUM (`SRUDB.dat` — ESE Database)
# ---------------------------------------------------------------------------
_SRUM_PROVIDERS = {
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}": "Application Resource Usage",
    "{973F5D5C-1D90-4944-BE8E-24B94231A174}": "Network Data Usage",
    "{DD6636C4-8929-4683-974E-22C046A43763}": "Network Connectivity",
    "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}": "Energy Usage",
    "{5C8CF1C7-7257-4F13-B223-970EF5939312}": "Application Timeline",
    "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}": "Energy Estimator",
    "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}": "Push Notifications",
}
_GUID_TEXT_RE = re.compile(rb"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
_UTF16_EXE_RE = re.compile(rb"(?:[A-Za-z0-9_\\/:.\- ]{1}\x00){4,160}\.\x00(?:e\x00x\x00e\x00|d\x00l\x00l\x00|p\x00s\x001\x00|b\x00a\x00t\x00)", re.IGNORECASE)
_SID_RE = re.compile(rb"S-1-5-(?:\d+-){2,8}\d+")


def _parse_srum_ese(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read(min(file_size, 32 * 1024 * 1024))
    if len(data) < 512 or data[4:8] != b"\xef\xcd\xab\x89":
        raise ValueError("Invalid ESE / SRUDB.dat header")

    fmt_ver, fmt_rev = struct.unpack_from("<II", data, 8)
    db_state = struct.unpack_from("<I", data, 52)[0]
    page_size = struct.unpack_from("<I", data, 236)[0]
    if page_size not in (2048, 4096, 8192, 16384, 32768):
        page_size = 4096
    state_map = {1: "JustCreated", 2: "DirtyShutdown", 3: "CleanShutdown", 4: "BeingConverted", 5: "ForceDetach"}

    # Discover SRUM provider GUID tables present in ESE catalog/pages
    found_guids: list[dict[str, str]] = []
    seen_g: set[str] = set()
    for m in _GUID_TEXT_RE.finditer(data):
        g = m.group(0).decode("ascii", errors="ignore").upper()
        if g not in seen_g:
            seen_g.add(g)
            found_guids.append({"guid": g, "provider": _SRUM_PROVIDERS.get(g, "ESE / SRUM Table")})
            if len(found_guids) >= 64:
                break

    # Recover tracked applications & Windows SIDs from SruDbIdMapTable pages
    apps: list[str] = []
    seen_apps: set[str] = set()
    for m in _UTF16_EXE_RE.finditer(data):
        s = m.group(0).decode("utf-16le", errors="ignore").strip()
        if s and s.lower() not in seen_apps:
            seen_apps.add(s.lower())
            apps.append(s)
            if len(apps) >= 200:
                break
    sids = sorted({m.group(0).decode("ascii", errors="ignore") for m in _SID_RE.finditer(data)})[:64]

    return {
        "kind": "srum",
        "format": "Windows SRUM / ESE Database (SRUDB.dat)",
        "meta": {
            "file_size": file_size,
            "ese_version": f"0x{fmt_ver:x}.{fmt_rev}",
            "page_size": page_size,
            "page_count": file_size // page_size,
            "db_state": state_map.get(db_state, str(db_state)),
        },
        "providers": found_guids,
        "applications": apps,
        "sids": sids,
        "anomalies": [],
        "summary": {
            "provider_count": len(found_guids),
            "application_count": len(apps),
            "sid_count": len(sids),
            "page_count": file_size // page_size,
        },
    }


def _parse_standalone_shimcache(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 8 * 1024 * 1024))
    entries = _parse_shimcache_blob(data, max_entries=500)
    return {
        "kind": "shimcache",
        "format": "Windows Shimcache (AppCompatCache)",
        "meta": {"file_size": os.path.getsize(path), "entry_count": len(entries)},
        "shimcache": entries,
        "anomalies": [],
        "summary": {"shimcache_count": len(entries)},
    }


def analyze_windows_artifact(path: str) -> dict[str, Any]:
    """Dispatch and cache standalone Windows DFIR artifact analysis."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Artifact not found: {path}")
    st = os.stat(path)
    cache_key = f"winart:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_winart_uncached(path))


def _analyze_winart_uncached(path: str) -> dict[str, Any]:
    det = detect_windows_artifact(path)
    kind = det["kind"]
    if kind == "regf":
        res = _parse_regf_hive(path)
    elif kind == "mft":
        res = _parse_mft(path)
    elif kind == "prefetch":
        res = _parse_prefetch(path)
    elif kind == "lnk":
        res = _parse_lnk(path)
    elif kind == "evtx":
        res = _parse_evtx(path)
    elif kind == "usnjrnl":
        res = _parse_usn_journal(path)
    elif kind == "jumplist":
        res = _parse_jumplist(path)
    elif kind == "srum":
        res = _parse_srum_ese(path)
    elif kind == "shimcache":
        res = _parse_standalone_shimcache(path)
    else:
        raise ValueError(
            "Unsupported or unrecognized Windows artifact format "
            "(supported: regf/Shimcache/Amcache/Shellbags, $MFT, .pf, .lnk, .evtx, $UsnJrnl:$J, JumpLists, SRUDB.dat)"
        )
    res["filename"] = os.path.basename(path)
    return res
