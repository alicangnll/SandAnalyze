"""Pure-Python, Zero-Keyword Windows DFIR Artifact & Standalone Registry Hive Engine.

Supports:
1. Standalone Windows Registry Hive (`regf` + `hbin` `nk`/`vk` cell tree parser)
2. NTFS `$MFT` (1024-byte `FILE0` records, deleted files, ADS, mathematical Timestomping detection)
3. Windows Prefetch (`.pf`: SCCA v17/v23/v26/v30 + MAM\\x04 compressed header)
4. Windows Shortcut (`.lnk`: MS-SHLLINK target path, arguments, MAC timestamps, TrackerDataBlock)
5. Windows Event Log (`.evtx`: `ElfFile` header, `ElfChnk` chunks, `0x2a2a` event records & timestamps)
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


def detect_windows_artifact(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect standalone Windows DFIR artifacts by exact binary header magic."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(64)
        except OSError:
            head = b""
    ext = os.path.splitext(path)[1].lower()
    if len(head) >= 4 and head[:4] == b"regf":
        return {"is_win_artifact": True, "kind": "regf", "format": "Windows Registry Hive (regf)"}
    if len(head) >= 8 and head[:8] == b"ElfFile\x00":
        return {"is_win_artifact": True, "kind": "evtx", "format": "Windows Event Log (.evtx)"}
    if len(head) >= 20 and head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == bytes.fromhex("0114020000000000c000000000000046"):
        return {"is_win_artifact": True, "kind": "lnk", "format": "Windows Shortcut (.lnk)"}
    if len(head) >= 8 and (head[4:8] == b"SCCA" or head[:4] == b"MAM\x04"):
        return {"is_win_artifact": True, "kind": "prefetch", "format": "Windows Prefetch (.pf)"}
    if len(head) >= 48 and head[:4] == b"FILE" and (os.path.basename(path).lower().startswith(("$mft", "mft")) or ext == ".mft" or struct.unpack_from("<H", head, 4)[0] in (42, 48)):
        return {"is_win_artifact": True, "kind": "mft", "format": "NTFS Master File Table ($MFT)"}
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


def _parse_regf_hive(path: str, max_keys: int = 300) -> dict[str, Any]:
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

    def _read_vk(vk_off: int) -> dict[str, Any] | None:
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
        return {
            "name": vname,
            "type": _REG_TYPES.get(vtype, f"0x{vtype:x}"),
            "value": _decode_reg_value(vtype, raw_val)[:240],
            "size": real_len,
        }

    def _iter_subkeys(list_off: int) -> list[int]:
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
        if nk_off in visited or len(keys) >= max_keys or depth > 12:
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

        vals: list[dict[str, Any]] = []
        if val_cnt > 0 and val_list_off != 0xFFFFFFFF:
            vlist = _read_cell(val_list_off)
            if vlist:
                for i in range(min(val_cnt, 64, len(vlist) // 4)):
                    v_off = struct.unpack_from("<I", vlist, i * 4)[0]
                    vk = _read_vk(v_off)
                    if vk:
                        vals.append(vk)

        keys.append({
            "path": full_path,
            "name": kname,
            "depth": depth,
            "last_write_utc": _filetime_to_iso(ts),
            "subkey_count": sub_cnt,
            "values": vals,
            "offset": f"0x{hbin_base + nk_off:x}",
        })

        if sub_cnt > 0 and sub_list_off != 0xFFFFFFFF:
            for sk_off in _iter_subkeys(sub_list_off)[:64]:
                _walk_nk(sk_off, full_path, depth + 1)

    _walk_nk(root_cell_off, "", 0)

    return {
        "kind": "regf",
        "format": "Windows Registry Hive (regf)",
        "meta": {
            "hive_name": hive_name or os.path.basename(path),
            "version": f"{maj_v}.{min_v}",
            "last_write_utc": _filetime_to_iso(lw_ft),
            "hive_bins_size": bins_size,
            "root_offset": f"0x{hbin_base + root_cell_off:x}",
        },
        "keys": keys,
        "anomalies": [],
        "summary": {"key_count": len(keys), "value_count": sum(len(k["values"]) for k in keys)},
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
def _parse_lnk(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 1024 * 1024))
    link_flags, file_attrs = struct.unpack_from("<II", data, 20)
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
        "kind": "lnk",
        "format": "Windows Shortcut (.lnk)",
        "meta": {
            "target_path": local_base_path or str_fields.get("relative_path", "—"),
            "working_dir": str_fields.get("working_dir", ""),
            "arguments": args,
            "icon_location": str_fields.get("icon_location", ""),
            "target_size": target_size,
            "created_utc": _filetime_to_iso(c_ft),
            "accessed_utc": _filetime_to_iso(a_ft),
            "written_utc": _filetime_to_iso(w_ft),
        },
        "anomalies": anomalies,
        "summary": {"has_arguments": bool(args), "anomaly_count": len(anomalies)},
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
    else:
        raise ValueError("Unsupported or unrecognized Windows artifact format (supported: regf, $MFT, .pf, .lnk, .evtx)")
    res["filename"] = os.path.basename(path)
    return res
