"""Flask Blueprint for DFIR Engines (RAM, Disk/E01/VMDK/VHDX/QCOW2, Artifacts, Browser, PCAP, UFED, Docker, Docs, Firmware, Timeline, Pivot, Export)."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
from typing import Any

from flask import Blueprint, Response, current_app, jsonify, request, send_file
from werkzeug.utils import secure_filename

from sandanalyze.cache import API_ANALYSIS_CACHE, file_fingerprint
from sandanalyze.inspector import inspect_binary

_TEXT_EXTS = {
    ".txt", ".ini", ".cfg", ".conf", ".inf", ".log", ".bat", ".cmd", ".ps1", ".psm1",
    ".vbs", ".js", ".ts", ".json", ".xml", ".yaml", ".yml", ".toml", ".html", ".htm",
    ".css", ".csv", ".md", ".py", ".sh", ".bash", ".zsh", ".reg", ".sql", ".c", ".h", ".cpp",
}


def _is_text_payload(filename: str, raw: bytes) -> bool:
    if not raw:
        return True
    sample = raw[:8192]
    if b"\x00" in sample:
        try:
            dec = sample.decode("utf-16-le")
            printable = sum(1 for ch in dec if ch.isprintable() or ch in "\r\n\t")
            if len(dec) >= 8 and (printable / len(dec)) >= 0.88:
                return True
        except Exception:
            pass
        return False
    ext = os.path.splitext(filename.lower())[1]
    if ext in _TEXT_EXTS:
        return True
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(sample)) >= 0.85


def _decode_text_payload(raw: bytes) -> str:
    sample = raw[:256 * 1024]
    if b"\x00" in sample[:256]:
        try:
            return sample.decode("utf-16-le", errors="replace").replace("\x00", "")
        except Exception:
            pass
    return sample.decode("utf-8", errors="replace")


def _safe_download_name(raw: str, fallback: str = "file.bin") -> str:
    """File name safe for disk and for a Content-Disposition header; the input comes from evidence."""
    base = os.path.basename(str(raw or "").replace("\\", "/"))
    name = secure_filename(base)
    if not name:
        ext = re.sub(r"[^a-z0-9]", "", os.path.splitext(base)[1].lower())[:8]
        name = f"extracted.{ext or 'bin'}"
    return name[:120]


def create_dfir_blueprint(base_dir: str, manager: Any, annotations_store: Any) -> Blueprint:
    bp = Blueprint("dfir", __name__)

    def _store_extracted(raw_name: str, raw: bytes) -> tuple[str, str]:
        """Write an extracted artifact into the active workspace under a safe name that never replaces evidence."""
        safe = _safe_download_name(raw_name, "extracted.bin")
        os.makedirs(manager.uploads_dir, exist_ok=True)
        dst = os.path.join(manager.uploads_dir, safe)
        stem, ext = os.path.splitext(safe)
        suffix = 1
        while os.path.lexists(dst):
            safe = f"{stem}_{suffix}{ext}"
            dst = os.path.join(manager.uploads_dir, safe)
            suffix += 1
        with open(dst, "wb") as f:
            f.write(raw)
        return safe, dst

    # -----------------------------------------------------------------------
    # RAM Forensics 3.0
    # -----------------------------------------------------------------------
    @bp.route("/api/memforensics/<path:filename>", methods=["GET"])
    def api_memforensics(filename: str):
        try:
            from sandanalyze.memory_forensics import analyze_memory_image

            path = manager.resolve_sample_path(filename)
            fp = file_fingerprint(path)
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("memforensics", fp), lambda: analyze_memory_image(path)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Memory forensics failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/process", methods=["GET"])
    def api_memforensics_process(filename: str):
        try:
            from sandanalyze.memory_forensics import inspect_memory_process

            path = manager.resolve_sample_path(filename)
            off_str = (request.args.get("offset") or "").strip()
            name = (request.args.get("name") or "").strip() or None
            off = int(off_str, 0) if off_str else None
            fp = file_fingerprint(path)
            res = API_ANALYSIS_CACHE.get_or_compute(
                ("mem_proc", fp, off, name or ""),
                lambda: inspect_memory_process(path, offset=off, name=name),
            )
            return jsonify(res)
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Process inspection failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/module", methods=["GET"])
    def api_memforensics_module(filename: str):
        try:
            from sandanalyze.memory_forensics import inspect_memory_module

            path = manager.resolve_sample_path(filename)
            off_s = (request.args.get("offset") or "").strip()
            name = (request.args.get("name") or "").strip() or None
            idx_s = (request.args.get("index") or "").strip()
            off = int(off_s, 0) if off_s else None
            idx = int(idx_s) if idx_s.isdigit() else None
            return jsonify(inspect_memory_module(path, offset=off, name=name, index=idx))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Module inspection failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/netitem", methods=["GET"])
    def api_memforensics_netitem(filename: str):
        try:
            from sandanalyze.memory_forensics import inspect_memory_network_item

            path = manager.resolve_sample_path(filename)
            off_s = (request.args.get("offset") or "").strip()
            indicator = (request.args.get("indicator") or "").strip()
            off = int(off_s, 0) if off_s else None
            return jsonify(inspect_memory_network_item(path, offset=off, indicator=indicator))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Network item inspection failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/artifact", methods=["GET"])
    def api_memforensics_artifact(filename: str):
        try:
            from sandanalyze.memory_forensics import inspect_memory_artifact

            path = manager.resolve_sample_path(filename)
            off_s = (request.args.get("offset") or "").strip()
            kind = (request.args.get("kind") or "artifact").strip()
            value = (request.args.get("value") or "").strip()
            off = int(off_s, 0) if off_s else None
            return jsonify(inspect_memory_artifact(path, offset=off, kind=kind, value=value))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Artifact inspection failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/procdump", methods=["POST"])
    def api_memforensics_procdump(filename: str):
        try:
            from sandanalyze.memory_forensics import dump_process_pe

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            off_raw = payload.get("offset")
            offset = int(str(off_raw), 0) if off_raw not in (None, "") else None
            name = (payload.get("name") or "").strip() or None
            base_raw = payload.get("base_va")
            base_va = int(str(base_raw), 0) if base_raw not in (None, "") else None
            out_name, raw, meta = dump_process_pe(path, offset=offset, name=name, base_va=base_va)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "meta": meta, "message": f"Reconstructed {safe} ({len(raw)} bytes, {meta['pages_mapped']}/{meta['pages_total']} pages)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Live procdump failed: {exc}"}), 500

    @bp.route("/api/memforensics/<path:filename>/file", methods=["GET"])
    def api_mem_file_view(filename: str):
        try:
            from sandanalyze.memory_forensics import analyze_memory_image, dump_process_pe

            path = manager.resolve_sample_path(filename)
            raw_path = (request.args.get("path") or "").strip()
            if not raw_path:
                return jsonify({"error": "Missing path"}), 400
            base = os.path.basename(raw_path.replace("\\", "/")) or "artifact.bin"
            base_low = base.lower()
            fp = file_fingerprint(path)
            mf = API_ANALYSIS_CACHE.get_or_compute(("memforensics", fp), lambda: analyze_memory_image(path))

            raw = b""
            source_note = ""
            for mod in mf.get("modules", []):
                mname = os.path.basename(str(mod.get("name") or "").replace("\\", "/")).lower()
                if mname and (mname == base_low or base_low in mname):
                    off = int(str(mod.get("offset") or "0"), 0)
                    sz = min(max(int(mod.get("size") or 65536), 4096), 16 * 1024 * 1024)
                    with open(path, "rb") as f:
                        f.seek(off)
                        raw = f.read(sz)
                    source_note = f"In-memory module @ {mod.get('offset')} ({len(raw)} bytes)"
                    break

            if not raw:
                for proc in mf.get("processes", []):
                    pname = str(proc.get("name") or "").lower()
                    if pname and (pname == base_low or pname == os.path.splitext(base_low)[0]):
                        try:
                            poff = int(str(proc.get("offset") or "0"), 0) if proc.get("offset") else None
                            _, raw, _meta = dump_process_pe(path, offset=poff, name=proc["name"])
                            source_note = f"CR3 procdump ({proc['name']} @ {proc.get('offset')})"
                            break
                        except Exception:
                            pass

            if not raw:
                needles = [raw_path.encode("utf-16-le"), base.encode("utf-16-le"), raw_path.encode("utf-8"), base.encode("utf-8")]
                file_sz = os.path.getsize(path)
                found_off = -1
                with open(path, "rb") as f:
                    chunk_sz = 4 * 1024 * 1024
                    pos = 0
                    while pos < min(file_sz, 256 * 1024 * 1024):
                        f.seek(pos)
                        buf = f.read(chunk_sz + 512)
                        if not buf:
                            break
                        for nd in needles:
                            idx = buf.find(nd)
                            if idx >= 0:
                                found_off = pos + idx
                                break
                        if found_off >= 0:
                            break
                        pos += chunk_sz
                    if found_off >= 0:
                        page_start = found_off & ~0xFFF
                        f.seek(page_start)
                        raw = f.read(16384)
                        source_note = f"Resident RAM page @ 0x{page_start:x} (16 KiB window)"

            if not raw:
                return jsonify({"error": f"File '{base}' path was referenced in RAM metadata, but its binary/text pages are not resident in this memory dump."}), 404

            if request.args.get("download") == "1":
                return send_file(io.BytesIO(raw), as_attachment=True, download_name=_safe_download_name(base, "artifact.bin"), mimetype="application/octet-stream")

            is_txt = _is_text_payload(base, raw)
            text_out = ""
            if is_txt or os.path.splitext(base_low)[1] in _TEXT_EXTS:
                is_txt = True
                text_out = _decode_text_payload(raw)

            return jsonify({
                "ok": True,
                "filename": base,
                "size": len(raw),
                "is_text": is_txt,
                "source": source_note,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "text": text_out,
            })
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Memory file lookup failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # Disk Images (Raw, E01/EWF, QCOW2, VHDX, VMDK), Filesystems & Carving
    # -----------------------------------------------------------------------
    @bp.route("/api/mbr/<path:filename>", methods=["GET"])
    def api_mbr(filename: str):
        try:
            from sandanalyze.mbr_analyzer import analyze_mbr_image

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_mbr_image(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"MBR/Disk analysis failed: {exc}"}), 500

    @bp.route("/api/disk/<path:filename>/fs", methods=["GET"])
    def api_disk_fs(filename: str):
        try:
            from sandanalyze.disk_fs import browse_disk_partition

            path = manager.resolve_sample_path(filename)
            off_raw = (request.args.get("offset") or "0").strip()
            part_off = int(off_raw, 0)
            return jsonify(browse_disk_partition(path, partition_offset=part_off))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Disk FS browse failed: {exc}"}), 500

    @bp.route("/api/disk/<path:filename>/view", methods=["GET"])
    def api_disk_view(filename: str):
        try:
            from sandanalyze.disk_fs import extract_disk_file

            path = manager.resolve_sample_path(filename)
            part_off = int((request.args.get("offset") or "0").strip(), 0)
            file_id = (request.args.get("file_id") or "").strip()
            if not file_id:
                return jsonify({"error": "Missing file_id"}), 400
            out_name, raw = extract_disk_file(path, partition_offset=part_off, file_id=file_id)
            safe = _safe_download_name(out_name, "file.bin")
            if request.args.get("download") == "1":
                return send_file(io.BytesIO(raw), as_attachment=True, download_name=safe, mimetype="application/octet-stream")
            is_txt = _is_text_payload(safe, raw)
            return jsonify({
                "ok": True,
                "filename": safe,
                "size": len(raw),
                "is_text": is_txt,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "text": _decode_text_payload(raw) if is_txt else "",
            })
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Disk file view failed: {exc}"}), 500

    @bp.route("/api/disk/<path:filename>/extract", methods=["POST"])
    def api_disk_extract(filename: str):
        try:
            from sandanalyze.disk_fs import extract_disk_file

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            part_off = int(str(payload.get("offset") or "0"), 0)
            file_id = (payload.get("file_id") or "").strip()
            if not file_id:
                return jsonify({"error": "Missing file_id"}), 400
            out_name, raw = extract_disk_file(path, partition_offset=part_off, file_id=file_id)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Disk file extract failed: {exc}"}), 500

    @bp.route("/api/carve/<path:filename>", methods=["GET"])
    def api_carve(filename: str):
        try:
            from sandanalyze.file_carver import carve_raw_files

            path = manager.resolve_sample_path(filename)
            max_mb = max(4, min(512, int(request.args.get("max_mb") or 128)))
            fp = file_fingerprint(path)
            res = API_ANALYSIS_CACHE.get_or_compute(("carve", fp, max_mb), lambda: carve_raw_files(path, max_scan_mb=max_mb))
            return jsonify(res)
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Raw file carving failed: {exc}"}), 500

    @bp.route("/api/carve/<path:filename>/extract", methods=["POST"])
    def api_carve_extract(filename: str):
        try:
            from sandanalyze.file_carver import extract_carved_file

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            off = int(str(payload.get("offset") or "0"), 0)
            sz = int(payload.get("size") or 0)
            sname = (payload.get("suggested_name") or "").strip()
            if sz <= 0:
                return jsonify({"error": "Invalid size"}), 400
            out_name, raw = extract_carved_file(path, offset=off, size=sz, suggested_name=sname)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Carved {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Carve extract failed: {exc}"}), 500

    @bp.route("/api/carve/<path:filename>/download", methods=["GET"])
    def api_carve_download(filename: str):
        try:
            from sandanalyze.file_carver import extract_carved_file

            path = manager.resolve_sample_path(filename)
            off = int((request.args.get("offset") or "0").strip(), 0)
            sz = int((request.args.get("size") or "0").strip())
            sname = (request.args.get("name") or "").strip()
            if sz <= 0:
                return jsonify({"error": "Invalid size"}), 400
            out_name, raw = extract_carved_file(path, offset=off, size=sz, suggested_name=sname)
            return send_file(io.BytesIO(raw), as_attachment=True, download_name=_safe_download_name(out_name, "carved.bin"), mimetype="application/octet-stream")
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Carve download failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # Windows, Browser & Linux/macOS Forensic Artifacts
    # -----------------------------------------------------------------------
    @bp.route("/api/winartifact/<path:filename>", methods=["GET"])
    def api_winartifact(filename: str):
        try:
            from sandanalyze.win_artifacts import analyze_windows_artifact

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_windows_artifact(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Windows artifact parse failed: {exc}"}), 500

    @bp.route("/api/browser/<path:filename>", methods=["GET"])
    def api_browser_artifact(filename: str):
        """Parse Chrome/Edge, Firefox, or Safari browser SQLite DBs & extension manifests."""
        try:
            from sandanalyze.browser_artifacts import analyze_browser_artifact

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_browser_artifact(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Browser artifact parse failed: {exc}"}), 500

    @bp.route("/api/unix-artifact/<path:filename>", methods=["GET"])
    def api_unix_artifact(filename: str):
        try:
            from sandanalyze.unix_artifacts import analyze_unix_artifact

            path = manager.resolve_sample_path(filename)
            fp = file_fingerprint(path)
            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("unix_artifact", fp), lambda: analyze_unix_artifact(path)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Linux/macOS artifact analysis failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # PCAP / PCAPNG Network Forensics (JA4/JA4S, SMB2/3, Kerberos/NTLM, SSLKEYLOGFILE)
    # -----------------------------------------------------------------------
    @bp.route("/api/pcap/<path:filename>", methods=["GET"])
    def api_pcap(filename: str):
        try:
            from sandanalyze.pcap_analyzer import analyze_pcap_file

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_pcap_file(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"PCAP analysis failed: {exc}"}), 500

    @bp.route("/api/pcap/<path:filename>/decrypt", methods=["POST"])
    def api_pcap_decrypt(filename: str):
        """Re-analyze a PCAP/PCAPNG capture with an NSS SSLKEYLOGFILE for TLS 1.3 decryption."""
        try:
            from sandanalyze.pcap_analyzer import analyze_pcap_file

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            keylog = str(payload.get("keylog") or "")
            if not keylog.strip():
                return jsonify({"error": "SSLKEYLOGFILE content ('keylog') is required"}), 400
            if len(keylog) > 8 * 1024 * 1024:
                return jsonify({"error": "SSLKEYLOGFILE content exceeds 8 MB"}), 413
            return jsonify(analyze_pcap_file(path, keylog_text=keylog))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"PCAP TLS decrypt failed: {exc}"}), 500

    @bp.route("/api/pcap/<path:filename>/flow", methods=["GET"])
    def api_pcap_flow(filename: str):
        try:
            from sandanalyze.pcap_analyzer import inspect_pcap_flow

            path = manager.resolve_sample_path(filename)
            flow_id = (request.args.get("id") or "").strip()
            if not flow_id:
                return jsonify({"error": "Missing flow id parameter"}), 400
            return jsonify(inspect_pcap_flow(path, flow_id))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"PCAP flow inspect failed: {exc}"}), 500

    @bp.route("/api/pcap/<path:filename>/extract", methods=["POST"])
    def api_pcap_extract(filename: str):
        try:
            from sandanalyze.pcap_analyzer import extract_pcap_object

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            idx = int(payload.get("index") or 0)
            out_name, raw = extract_pcap_object(path, index=idx)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"PCAP extract failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # Documents, Firmware, Docker, UFED
    # -----------------------------------------------------------------------
    @bp.route("/api/doc/<path:filename>", methods=["GET"])
    def api_doc(filename: str):
        try:
            from sandanalyze.doc_analyzer import analyze_document_file

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_document_file(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Document analysis failed: {exc}"}), 500

    @bp.route("/api/doc/<path:filename>/extract", methods=["POST"])
    def api_doc_extract(filename: str):
        try:
            from sandanalyze.doc_analyzer import extract_document_artifact

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            idx = int(payload.get("index") or 0)
            out_name, raw = extract_document_artifact(path, index=idx)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Document extract failed: {exc}"}), 500

    @bp.route("/api/firmware/<path:filename>", methods=["GET"])
    def api_firmware(filename: str):
        try:
            from sandanalyze.firmware_analyzer import analyze_firmware_image

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_firmware_image(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Firmware scan failed: {exc}"}), 500

    @bp.route("/api/firmware/<path:filename>/extract", methods=["POST"])
    def api_firmware_extract(filename: str):
        try:
            from sandanalyze.firmware_analyzer import extract_firmware_section

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            idx = int(payload.get("index") or 0)
            out_name, raw = extract_firmware_section(path, index=idx)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Firmware extract failed: {exc}"}), 500

    @bp.route("/api/docker/<path:filename>", methods=["GET"])
    def api_docker(filename: str):
        try:
            from sandanalyze.docker_analyzer import analyze_docker_image

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_docker_image(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Docker image analysis failed: {exc}"}), 500

    @bp.route("/api/docker/<path:filename>/extract", methods=["POST"])
    def api_docker_extract(filename: str):
        try:
            from sandanalyze.docker_analyzer import extract_docker_file

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            layer_path = (payload.get("layer_path") or "").strip()
            member = (payload.get("member") or "").strip()
            if not layer_path or not member:
                return jsonify({"error": "Missing layer_path or member"}), 400
            out_name, raw = extract_docker_file(path, layer_path, member)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Docker extract failed: {exc}"}), 500

    @bp.route("/api/ufed/<path:filename>", methods=["GET"])
    def api_ufed(filename: str):
        try:
            from sandanalyze.ufed_analyzer import analyze_ufed_image

            path = manager.resolve_sample_path(filename)
            return jsonify(analyze_ufed_image(path))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"UFED analysis failed: {exc}"}), 500

    @bp.route("/api/ufed/<path:filename>/sqlite", methods=["GET"])
    def api_ufed_sqlite(filename: str):
        try:
            from sandanalyze.ufed_analyzer import inspect_ufed_sqlite

            path = manager.resolve_sample_path(filename)
            member = (request.args.get("member") or "").strip()
            table = (request.args.get("table") or "").strip() or None
            limit = int(request.args.get("limit") or 100)
            if not member:
                return jsonify({"error": "Missing member parameter"}), 400
            return jsonify(inspect_ufed_sqlite(path, member, table=table, limit=limit))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"UFED SQLite inspect failed: {exc}"}), 500

    @bp.route("/api/ufed/<path:filename>/extract", methods=["POST"])
    def api_ufed_extract(filename: str):
        try:
            from sandanalyze.ufed_analyzer import extract_ufed_file

            path = manager.resolve_sample_path(filename)
            payload = request.get_json(silent=True) or {}
            member = (payload.get("member") or "").strip()
            if not member:
                return jsonify({"error": "Missing member path"}), 400
            out_name, raw = extract_ufed_file(path, member)
            safe, _dst = _store_extracted(out_name, raw)
            return jsonify({"ok": True, "filename": safe, "size": len(raw), "message": f"Extracted {safe} ({len(raw)} bytes)"})
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"UFED extract failed: {exc}"}), 500

    # -----------------------------------------------------------------------
    # Timeline, Pivot Graph, Report Export, Decoder, Fingerprinting, Heuristics
    # -----------------------------------------------------------------------
    @bp.route("/api/timeline/<path:filename>", methods=["GET"])
    def api_timeline_single(filename: str):
        try:
            from sandanalyze.timeline_engine import build_super_timeline

            path = manager.resolve_sample_path(filename)
            limit = int(request.args.get("limit") or 500)
            return jsonify(build_super_timeline([(filename, path)], limit=min(max(10, limit), 1500)))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Timeline failed: {exc}"}), 500

    @bp.route("/api/timeline", methods=["GET"])
    def api_timeline_all():
        try:
            from sandanalyze.timeline_engine import build_super_timeline

            limit = int(request.args.get("limit") or 600)
            samples = manager.list_samples()[:12]
            pairs = []
            for s in samples:
                try:
                    pairs.append((s["name"], manager.resolve_sample_path(s["name"])))
                except Exception:
                    pass
            return jsonify(build_super_timeline(pairs, limit=min(max(10, limit), 1500)))
        except Exception as exc:
            return jsonify({"error": f"Workspace timeline failed: {exc}"}), 500

    @bp.route("/api/export/<path:filename>", methods=["GET"])
    def api_export_report(filename: str):
        try:
            from sandanalyze.report_exporter import collect_deep_findings, export_html_report, export_stix21_bundle
            from sandanalyze.timeline_engine import build_super_timeline

            path = manager.resolve_sample_path(filename)
            fmt = (request.args.get("format") or "html").strip().lower()
            insp = inspect_binary(path)
            deep = collect_deep_findings(path)
            if fmt == "stix":
                bundle = export_stix21_bundle(filename, insp, deep=deep)
                resp = current_app.response_class(response=json.dumps(bundle, indent=2), status=200, mimetype="application/json")
                resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(filename)}.stix.json"'
                return resp
            tl = build_super_timeline([(filename, path)], limit=100)
            ann = annotations_store.get(filename)
            notes = (ann or {}).get("notes", "") if isinstance(ann, dict) else ""
            html_doc = export_html_report(filename, insp, timeline=tl, notes=notes, deep=deep)
            resp = current_app.response_class(response=html_doc, status=200, mimetype="text/html; charset=utf-8")
            resp.headers["Content-Disposition"] = f'attachment; filename="{os.path.basename(filename)}_report.html"'
            return resp
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Report export failed: {exc}"}), 500

    @bp.route("/api/fingerprint/<path:filename>", methods=["GET"])
    def api_fingerprint(filename: str):
        try:
            from sandanalyze.pe_fingerprint import analyze_pe_fingerprint

            path = manager.resolve_sample_path(filename)
            sample_dirs = [manager.uploads_dir, os.path.join(base_dir, "exefiles")]
            return jsonify(analyze_pe_fingerprint(path, sample_dirs=sample_dirs))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Fingerprint analysis failed: {exc}"}), 500

    @bp.route("/api/decode", methods=["POST"])
    def api_decode_pipeline():
        try:
            from sandanalyze.decoder_pipeline import run_decoder_pipeline

            payload = request.get_json(silent=True) or {}
            input_mode = str(payload.get("input_mode") or "text").lower()
            steps = payload.get("steps") or []
            if payload.get("sample"):
                path = manager.resolve_sample_path(str(payload["sample"]))
                off = max(0, int(str(payload.get("offset") or "0"), 0))
                length = max(1, min(4 * 1024 * 1024, int(payload.get("length") or 4096)))
                with open(path, "rb") as f:
                    f.seek(off)
                    raw = f.read(length)
            elif input_mode == "hex":
                clean = re.sub(r"[^0-9a-fA-F]", "", str(payload.get("data") or ""))
                if len(clean) % 2:
                    clean = clean[:-1]
                raw = bytes.fromhex(clean)
            elif input_mode == "base64":
                raw = base64.b64decode(str(payload.get("data") or "").encode("ascii", errors="ignore"), validate=False)
            else:
                raw = str(payload.get("data") or "").encode("utf-8", errors="replace")

            res = run_decoder_pipeline(raw, steps)
            out_bytes = res.pop("output_bytes")
            if payload.get("save_as"):
                safe = secure_filename(str(payload["save_as"])) or "decoded_payload.bin"
                dst = os.path.join(manager.uploads_dir, safe)
                with open(dst, "wb") as f:
                    f.write(out_bytes)
                res["saved_as"] = safe
            return jsonify(res)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:
            return jsonify({"error": f"Decoder pipeline failed: {exc}"}), 500

    @bp.route("/api/pivot-graph", methods=["GET"])
    def api_pivot_graph():
        try:
            from sandanalyze.pivot_graph import build_pivot_graph

            sample_dirs = [manager.uploads_dir, os.path.join(base_dir, "exefiles")]
            return jsonify(build_pivot_graph(sample_dirs))
        except Exception as exc:
            return jsonify({"error": f"Pivot graph build failed: {exc}"}), 500

    @bp.route("/api/heuristics/<path:filename>", methods=["GET"])
    def api_heuristics(filename: str):
        try:
            from sandanalyze.heuristic_engine import analyze_binary_heuristics
            from sandanalyze.memory_forensics import analyze_memory_image, detect_memory_image

            path = manager.resolve_sample_path(filename)
            fp = file_fingerprint(path)

            def _compute():
                det = detect_memory_image(path)
                if det.get("is_memory_image"):
                    mf = analyze_memory_image(path)
                    return {"mode": "memory_image", "filename": filename, **(mf.get("heuristics") or {})}
                insp = inspect_binary(path)
                return {"mode": "binary", "filename": filename, **(insp.get("heuristics") or analyze_binary_heuristics(path, insp))}

            return jsonify(API_ANALYSIS_CACHE.get_or_compute(("heuristics", fp), _compute))
        except FileNotFoundError:
            return jsonify({"error": "Sample not found"}), 404
        except Exception as exc:
            return jsonify({"error": f"Heuristic analysis failed: {exc}"}), 500

    return bp
