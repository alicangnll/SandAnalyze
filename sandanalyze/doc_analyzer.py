"""Pure-Python, Zero-Keyword Document & Email Forensics Engine (PDF, OOXML/OLE2, EML).

Supports:
1. PDF (`%PDF-`):
   - Binary object & stream graph parsing (`N M obj ... endobj`, FlateDecode zlib decompression)
   - Structural action/active-content tags (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`,
     `/URI`, `/EmbeddedFile`, `/RichMedia`, `/XFA`, `/ObjStm`)
   - Embedded file / PE / shellcode carving with 1-click extraction
2. Office OOXML (`.docx`, `.xlsx`, `.pptx`) & OLE2 Compound Binary (`.doc`, `.xls`, `.ppt`, `D0 CF 11 E0`):
   - OOXML ZIP structure: core/app metadata, `vbaProject.bin` macro presence, external relationship
     injection (`TargetMode="External"` in `_rels/*.rels`), embedded `oleObject*` / ActiveX / media
   - OLE2 FAT/directory entry parser: recovers stream names (`WordDocument`, `Workbook`, `VBA`, `_VBA_PROJECT`, etc.)
3. Email (`.eml` RFC 5322):
   - Full header parsing (`From`, `To`, `Subject`, `Date`, `Message-ID`, `Return-Path`, `Reply-To`)
   - `Received:` hop chain (sender IP / mail server trace)
   - Authentication headers (`Authentication-Results`, `Received-SPF`, `DKIM-Signature`)
   - Attachment listing + SHA256 + 1-click extraction into `uploads/`
"""

from __future__ import annotations

import email
import email.policy
import hashlib
import os
import re
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE
from sandanalyze.safe_io import assert_bounded_zip, safe_zip_read, safe_zlib_decompress
from sandanalyze.heuristic_engine import shannon_entropy

_PDF_ACTION_TAGS = (
    b"/JavaScript", b"/JS", b"/OpenAction", b"/AA", b"/Launch",
    b"/EmbeddedFile", b"/URI", b"/SubmitForm", b"/GoToR", b"/RichMedia", b"/XFA", b"/ObjStm",
)


_MAX_PDF_STREAM_BYTES = 64 * 1024 * 1024
_PDF_OBJ_HEAD_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b")


def _iter_pdf_objects(data: bytes, max_objects: int):
    """Yield (obj_id, body) for `N M obj ... endobj` using index searches.

    An object without `endobj` ends at the next object header, so a file full of unterminated
    objects costs linear rather than quadratic time (the previous lazy regex scanned to EOF per match).
    """
    pos = 0
    yielded = 0
    while yielded < max_objects:
        m = _PDF_OBJ_HEAD_RE.search(data, pos)
        if not m:
            return
        start = m.end()
        end = data.find(b"endobj", start)
        nxt = _PDF_OBJ_HEAD_RE.search(data, start)
        limit = nxt.start() if nxt else len(data)
        if end == -1 or end > limit:
            end = limit
        pos = max(end + 6, start)
        yielded += 1
        yield int(m.group(1)), data[start:end]


def detect_document_file(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect PDF, Office OOXML/OLE2, or RFC 5322 EML by binary header / structure."""
    ext = os.path.splitext(path)[1].lower()
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(2048)
        except OSError:
            head = b""

    if head.startswith(b"%PDF-"):
        return {"is_doc": True, "kind": "pdf", "format": "PDF Document"}
    if len(head) >= 8 and head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and ext not in (".automaticdestinations-ms", ".customdestinations-ms"):
        return {"is_doc": True, "kind": "ole2", "format": "Microsoft OLE2 Compound Document"}
    if head[:4] == b"PK\x03\x04":
        try:
            assert_bounded_zip(path)
            with zipfile.ZipFile(path, "r") as zf:
                names = {zi.filename for zi in zf.infolist()[:200]}
            if "[Content_Types].xml" in names and any(n.startswith(("word/", "xl/", "ppt/")) for n in names):
                kind_lbl = "DOCX" if any(n.startswith("word/") for n in names) else ("XLSX" if any(n.startswith("xl/") for n in names) else "PPTX")
                return {"is_doc": True, "kind": "ooxml", "format": f"Microsoft Office OOXML ({kind_lbl})"}
        except Exception:
            pass
    if ext == ".eml" or (b"\nFrom:" in head[:1024] and (b"\nSubject:" in head[:1024] or b"\nDate:" in head[:1024]) and (b"\nMIME-Version:" in head[:1024] or b"\nReceived:" in head[:1024])):
        return {"is_doc": True, "kind": "eml", "format": "RFC 5322 Email (.eml)"}
    return {"is_doc": False, "kind": "", "format": ""}


def _parse_pdf(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 32 * 1024 * 1024))

    ver_m = re.match(rb"%PDF-(\d+\.\d+)", data[:16])
    version = ver_m.group(1).decode("ascii") if ver_m else "unknown"

    tag_counts: dict[str, int] = {}
    for tg in _PDF_ACTION_TAGS:
        cnt = data.count(tg)
        if cnt:
            tag_counts[tg.decode("ascii")] = cnt

    # Parse PDF objects & FlateDecode streams
    objects: list[dict[str, Any]] = []
    uris: list[str] = []
    seen_uri: set[str] = set()
    extractables: list[dict[str, Any]] = []
    stream_idx = 0

    for obj_id, body in _iter_pdf_objects(data, max_objects=200):
        has_stream = b"stream" in body and b"endstream" in body
        decompressed_preview = ""
        raw_stream = b""
        if has_stream:
            ms = re.search(rb"stream\r?\n(.*?)\r?\n?endstream", body, re.S)
            if ms:
                raw_stream = ms.group(1)
                if b"/FlateDecode" in body[:512]:
                    try:
                        raw_stream = safe_zlib_decompress(raw_stream, max_bytes=_MAX_PDF_STREAM_BYTES)
                    except Exception:
                        pass
                if raw_stream:
                    decompressed_preview = "".join(chr(b) if (0x20 <= b <= 0x7E or b in (9, 10, 13)) else "." for b in raw_stream[:200]).strip()
                    if raw_stream[:2] == b"MZ" or raw_stream[:4] in (b"\x7fELF", b"PK\x03\x04") or b"/EmbeddedFile" in body[:512]:
                        extractables.append({
                            "index": stream_idx,
                            "obj_id": obj_id,
                            "name": f"pdf_obj{obj_id}_stream.bin",
                            "size": len(raw_stream),
                            "sha256": hashlib.sha256(raw_stream).hexdigest(),
                        })
                        stream_idx += 1

        for mu in re.finditer(rb"/URI\s*\(([^)]{4,240})\)", body):
            u = mu.group(1).decode("latin-1", errors="ignore").strip()
            if u and u not in seen_uri:
                seen_uri.add(u)
                uris.append(u)

        tags_here = [tg.decode("ascii") for tg in _PDF_ACTION_TAGS if tg in body[:1024]]
        if tags_here or has_stream:
            objects.append({
                "obj_id": obj_id,
                "tags": tags_here,
                "has_stream": has_stream,
                "stream_size": len(raw_stream),
                "preview": decompressed_preview[:160],
            })

    anomalies: list[dict[str, str]] = []
    if tag_counts.get("/JavaScript") or tag_counts.get("/JS"):
        anomalies.append({"severity": "high", "category": "pdf_javascript", "title": "Embedded PDF JavaScript", "detail": f"/JavaScript={tag_counts.get('/JavaScript', 0)}, /JS={tag_counts.get('/JS', 0)} active script object(s)."})
    if tag_counts.get("/OpenAction") or tag_counts.get("/AA"):
        anomalies.append({"severity": "high", "category": "pdf_auto_action", "title": "Automatic Execution Action (/OpenAction / /AA)", "detail": "Document defines an automatic trigger executed on open/page event."})
    if tag_counts.get("/Launch"):
        anomalies.append({"severity": "high", "category": "pdf_launch", "title": "External Command /Launch Action", "detail": "PDF contains /Launch action capable of invoking external executables."})
    if tag_counts.get("/EmbeddedFile") or extractables:
        anomalies.append({"severity": "medium", "category": "pdf_embedded_file", "title": f"Embedded File / Binary Stream ({len(extractables)})", "detail": "PDF embeds binary file payload(s) extractable for inspection."})

    return {
        "kind": "pdf",
        "format": f"PDF Document (v{version})",
        "meta": {"pdf_version": version, "file_size": len(data), "entropy": round(shannon_entropy(data[:262144]), 3), "action_tags": tag_counts},
        "objects": objects[:120],
        "uris": uris[:80],
        "extractables": extractables,
        "anomalies": anomalies,
        "summary": {"object_count": len(objects), "uri_count": len(uris), "extractable_count": len(extractables), "anomaly_count": len(anomalies)},
    }


def _parse_ooxml(path: str) -> dict[str, Any]:
    external_rels: list[dict[str, str]] = []
    macros: list[dict[str, Any]] = []
    embedded_objs: list[dict[str, Any]] = []
    core_meta: dict[str, str] = {}
    anomalies: list[dict[str, str]] = []

    assert_bounded_zip(path)
    with zipfile.ZipFile(path, "r") as zf:
        infos = zf.infolist()
        for zi in infos:
            low = zi.filename.lower()
            if low.endswith(".rels") and zi.file_size <= 512 * 1024:
                try:
                    root = ET.fromstring(safe_zip_read(zf, zi.filename, max_bytes=1024 * 1024))
                    for rel in root:
                        if (rel.attrib.get("TargetMode") or "").lower() == "external":
                            external_rels.append({
                                "source": zi.filename,
                                "type": (rel.attrib.get("Type") or "").rsplit("/", 1)[-1],
                                "target": rel.attrib.get("Target") or "",
                            })
                except Exception:
                    pass
            elif low.endswith("vbaproject.bin") or low.endswith(".bin") and "vba" in low:
                raw = safe_zip_read(zf, zi.filename, max_bytes=32 * 1024 * 1024)
                macros.append({"path": zi.filename, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            elif "embeddings/" in low or "activex/" in low:
                raw = safe_zip_read(zf, zi.filename, max_bytes=32 * 1024 * 1024)
                embedded_objs.append({"path": zi.filename, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
            elif low == "docprops/core.xml" and zi.file_size <= 65536:
                try:
                    root = ET.fromstring(safe_zip_read(zf, zi.filename, max_bytes=1024 * 1024))
                    for el in root:
                        tag = el.tag.rsplit("}", 1)[-1]
                        if (el.text or "").strip():
                            core_meta[tag] = el.text.strip()
                except Exception:
                    pass

    if macros:
        anomalies.append({"severity": "high", "category": "ooxml_vba_macro", "title": f"VBA Macro Container Present ({len(macros)})", "detail": ", ".join(m["path"] for m in macros)})
    if external_rels:
        anomalies.append({"severity": "high", "category": "ooxml_external_target", "title": f"External Relationship / Template Injection ({len(external_rels)})", "detail": ", ".join(f"{r['type']} -> {r['target']}" for r in external_rels[:4])})
    if embedded_objs:
        anomalies.append({"severity": "medium", "category": "ooxml_embedded", "title": f"Embedded OLE / ActiveX Object(s) ({len(embedded_objs)})", "detail": ", ".join(o["path"] for o in embedded_objs[:4])})

    extractables = [
        {"index": i, "member": item["path"], "name": os.path.basename(item["path"]), "size": item["size"], "sha256": item["sha256"]}
        for i, item in enumerate(macros + embedded_objs)
    ]

    return {
        "kind": "ooxml",
        "format": "Microsoft Office OOXML",
        "meta": core_meta or {"file_size": os.path.getsize(path)},
        "external_rels": external_rels,
        "macros": macros,
        "embedded_objs": embedded_objs,
        "extractables": extractables,
        "anomalies": anomalies,
        "summary": {"macro_count": len(macros), "external_rel_count": len(external_rels), "embedded_count": len(embedded_objs), "anomaly_count": len(anomalies)},
    }


def _parse_ole2(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        data = f.read(min(os.path.getsize(path), 16 * 1024 * 1024))
    sec_shift = struct.unpack_from("<H", data, 30)[0]
    sec_size = 1 << sec_shift if 9 <= sec_shift <= 12 else 512
    dir_sec = struct.unpack_from("<I", data, 48)[0]

    streams: list[dict[str, Any]] = []
    dir_off = (dir_sec + 1) * sec_size
    if dir_off + 128 <= len(data):
        for off in range(dir_off, min(len(data) - 128, dir_off + 64 * 128), 128):
            nlen = struct.unpack_from("<H", data, off + 64)[0]
            otype = data[off + 66]
            if otype not in (1, 2, 5) or nlen < 2 or nlen > 64:
                continue
            name = data[off : off + nlen].decode("utf-16le", errors="ignore").rstrip("\x00")
            sz = struct.unpack_from("<I", data, off + 120)[0]
            if name:
                streams.append({"name": name, "type": {1: "Storage", 2: "Stream", 5: "Root"}[otype], "size": sz})

    has_vba = any(s["name"].lower() in ("vba", "_vba_project", "macros", "dir") for s in streams)
    anomalies: list[dict[str, str]] = []
    if has_vba:
        anomalies.append({"severity": "high", "category": "ole2_vba_storage", "title": "OLE2 VBA Macro Storage Detected", "detail": "Compound document contains VBA macro directory streams."})

    return {
        "kind": "ole2",
        "format": "Microsoft OLE2 Compound Document",
        "meta": {"sector_size": sec_size, "dir_sector": dir_sec, "file_size": len(data)},
        "streams": streams,
        "extractables": [],
        "anomalies": anomalies,
        "summary": {"stream_count": len(streams), "has_vba": has_vba, "anomaly_count": len(anomalies)},
    }


def _parse_eml(path: str) -> dict[str, Any]:
    with open(path, "rb") as f:
        raw = f.read(min(os.path.getsize(path), 32 * 1024 * 1024))
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    headers = {
        "From": str(msg.get("From", "")),
        "To": str(msg.get("To", "")),
        "Reply-To": str(msg.get("Reply-To", "")),
        "Return-Path": str(msg.get("Return-Path", "")),
        "Subject": str(msg.get("Subject", "")),
        "Date": str(msg.get("Date", "")),
        "Message-ID": str(msg.get("Message-ID", "")),
        "Authentication-Results": str(msg.get("Authentication-Results", "")),
        "Received-SPF": str(msg.get("Received-SPF", "")),
    }
    received_hops = [str(r) for r in (msg.get_all("Received") or [])]

    attachments: list[dict[str, Any]] = []
    urls: list[str] = []
    seen_u: set[str] = set()
    body_preview = ""

    for part in msg.walk():
        ctype = part.get_content_type()
        fname = part.get_filename()
        if fname:
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "index": len(attachments),
                "name": fname,
                "content_type": ctype,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
            })
        elif ctype in ("text/plain", "text/html"):
            payload = part.get_payload(decode=True) or b""
            txt = payload.decode("utf-8", errors="ignore")
            if not body_preview:
                body_preview = txt[:600]
            for u in re.findall(r"https?://[^\s\"'<>]{4,200}", txt, re.I):
                if u not in seen_u:
                    seen_u.add(u)
                    urls.append(u)

    anomalies: list[dict[str, str]] = []
    if headers["Reply-To"] and headers["From"] and headers["Reply-To"].lower() != headers["From"].lower():
        anomalies.append({"severity": "medium", "category": "eml_reply_mismatch", "title": "From vs Reply-To Header Mismatch", "detail": f"From={headers['From']} != Reply-To={headers['Reply-To']}"})
    if "fail" in (headers["Authentication-Results"] + " " + headers["Received-SPF"]).lower():
        anomalies.append({"severity": "high", "category": "eml_auth_fail", "title": "SPF / DKIM / DMARC Authentication Failure", "detail": headers["Authentication-Results"] or headers["Received-SPF"]})

    return {
        "kind": "eml",
        "format": "RFC 5322 Email (.eml)",
        "meta": {k: v for k, v in headers.items() if v},
        "received_hops": received_hops,
        "urls": urls[:80],
        "body_preview": body_preview,
        "extractables": attachments,
        "anomalies": anomalies,
        "summary": {"hop_count": len(received_hops), "attachment_count": len(attachments), "url_count": len(urls), "anomaly_count": len(anomalies)},
    }


def extract_document_artifact(path: str, index: int = 0) -> tuple[str, bytes]:
    """Extract an embedded stream, macro, OLE object, or email attachment by index."""
    det = detect_document_file(path)
    kind = det["kind"]
    if kind == "eml":
        with open(path, "rb") as f:
            msg = email.message_from_bytes(f.read(), policy=email.policy.default)
        atts = [p for p in msg.walk() if p.get_filename()]
        if index < 0 or index >= len(atts):
            raise ValueError("Attachment index out of range")
        p = atts[index]
        return os.path.basename(p.get_filename()), p.get_payload(decode=True) or b""
    if kind == "ooxml":
        res = analyze_document_file(path)
        exts = res.get("extractables", [])
        if index < 0 or index >= len(exts):
            raise ValueError("OOXML extractable index out of range")
        with zipfile.ZipFile(path, "r") as zf:
            raw = safe_zip_read(zf, exts[index]["member"], max_bytes=64 * 1024 * 1024)
        return os.path.basename(exts[index]["name"]), raw
    if kind == "pdf":
        with open(path, "rb") as f:
            data = f.read(min(os.path.getsize(path), 32 * 1024 * 1024))
        cur = 0
        for obj_id, body in _iter_pdf_objects(data, max_objects=100000):
            ms = re.search(rb"stream\r?\n(.*?)\r?\n?endstream", body, re.S)
            if not ms:
                continue
            raw_s = ms.group(1)
            if b"/FlateDecode" in body[:512]:
                try:
                    raw_s = safe_zlib_decompress(raw_s, max_bytes=_MAX_PDF_STREAM_BYTES)
                except Exception:
                    pass
            if raw_s[:2] == b"MZ" or raw_s[:4] in (b"\x7fELF", b"PK\x03\x04") or b"/EmbeddedFile" in body[:512]:
                if cur == index:
                    return f"pdf_obj{obj_id}_stream.bin", raw_s
                cur += 1
        raise ValueError("PDF stream index out of range")
    raise ValueError("Extraction not supported for this document kind")


def analyze_document_file(path: str) -> dict[str, Any]:
    """Dispatch and cache PDF / Office / EML forensic analysis."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Document not found: {path}")
    st = os.stat(path)
    cache_key = f"doc:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_doc_uncached(path))


def _analyze_doc_uncached(path: str) -> dict[str, Any]:
    det = detect_document_file(path)
    kind = det["kind"]
    if kind == "pdf":
        res = _parse_pdf(path)
    elif kind == "ooxml":
        res = _parse_ooxml(path)
    elif kind == "ole2":
        res = _parse_ole2(path)
    elif kind == "eml":
        res = _parse_eml(path)
    else:
        raise ValueError("Unsupported document format (supported: PDF, DOCX/XLSX/PPTX, OLE2, EML)")
    res["filename"] = os.path.basename(path)
    return res
