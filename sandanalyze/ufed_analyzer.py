"""Pure-Python Cellebrite UFED Mobile Forensics Engine.

Supports:
- Cellebrite UFED Reader Reports (`.ufdr`)
- Cellebrite UFED Extraction Descriptors (`.ufd` INI metadata)
- Cellebrite UFED Logical / File-System Archives (`.ufdx`, `.zip`, `.tar`)
- Embedded Mobile SQLite Databases (`sms.db`, `mmssms.db`, `msgstore.db`,
  `contacts2.db`, `AddressBook.sqlitedb`, `calllog.db`, `History`, etc.)

Zero external CLI dependencies — uses Python standard library (`zipfile`,
`tarfile`, `xml.etree.ElementTree`, `sqlite3`, `configparser`).
"""

from __future__ import annotations

import configparser
import os
import re
import sqlite3
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from typing import Any

from sandanalyze.safe_io import assert_bounded_zip, open_readonly_sqlite, safe_zip_read

from sandanalyze.cache import API_ANALYSIS_CACHE

UFED_EXTS = {".ufdr", ".ufd", ".ufdx"}


def detect_ufed_image(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is a Cellebrite UFED report/extraction (.ufdr, .ufd, .ufdx, or UFED .zip)."""
    ext = os.path.splitext(path)[1].lower()
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(4096)
        except OSError:
            head = b""

    if ext == ".ufd":
        return {"is_ufed": True, "format": "Cellebrite UFED Descriptor (.ufd)", "kind": "ufd"}

    if head[:4] == b"PK\x03\x04":
        try:
            assert_bounded_zip(path)
            with zipfile.ZipFile(path, "r") as zf:
                names = [zi.filename for zi in zf.infolist()[:400]]
                low_names = {n.lower() for n in names}
                has_report_xml = any(n.endswith("report.xml") or n.endswith("extrainfo.xml") for n in low_names)
                has_ufd = any(n.endswith(".ufd") for n in low_names)
                has_mobile_fs = any(
                    k in n for n in low_names
                    for k in ("private/var/mobile/", "data/data/", "sms/sms.db", "mmssms.db", "addressbook.sqlitedb")
                )
                if ext in (".ufdr", ".ufdx") or has_report_xml or has_ufd or (has_mobile_fs and "androidmanifest.xml" not in low_names):
                    fmt = "Cellebrite UFED Report (.ufdr)" if (ext == ".ufdr" or has_report_xml) else "Cellebrite UFED Extraction Archive"
                    return {"is_ufed": True, "format": fmt, "kind": "zip"}
        except Exception:
            pass

    # Plaintext .ufd even if renamed
    if b"[DeviceInfo]" in head or b"[General]" in head and (b"IMEI=" in head or b"ExtractionType=" in head or b"UnitID=" in head):
        return {"is_ufed": True, "format": "Cellebrite UFED Descriptor (.ufd)", "kind": "ufd"}

    return {"is_ufed": False, "format": "", "kind": ""}


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _parse_ufd_text(text: str) -> dict[str, Any]:
    """Parse a Cellebrite .ufd INI-style extraction descriptor."""
    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # preserve case
    try:
        cp.read_string(text)
    except Exception:
        # Fallback line parser
        out: dict[str, Any] = {"raw": {}}
        for line in text.splitlines():
            if "=" in line and not line.strip().startswith(("#", ";", "[")):
                k, v = line.split("=", 1)
                out["raw"][k.strip()] = v.strip()
        return out

    sections: dict[str, dict[str, str]] = {}
    flat: dict[str, str] = {}
    for sec in cp.sections():
        sec_d = dict(cp.items(sec))
        sections[sec] = sec_d
        for k, v in sec_d.items():
            if k not in flat and v:
                flat[k] = v
    return {"sections": sections, "flat": flat}


def _extract_model_fields(elem: ET.Element) -> dict[str, str]:
    """Extract <field name='...'><value>...</value></field> pairs from a UFED XML <model>."""
    fields: dict[str, str] = {}
    for child in elem:
        ctag = _strip_ns(child.tag)
        if ctag == "field":
            fname = child.attrib.get("name") or ""
            val = ""
            for sub in child:
                if _strip_ns(sub.tag) == "value" and (sub.text or "").strip():
                    val = sub.text.strip()
                    break
            if not val and (child.text or "").strip():
                val = child.text.strip()
            if fname and val:
                fields[fname] = val
        elif ctag == "modelField":
            fname = child.attrib.get("name") or ""
            sub_vals: list[str] = []
            for sub in child.iter():
                if _strip_ns(sub.tag) == "value" and (sub.text or "").strip():
                    sub_vals.append(sub.text.strip())
            if fname and sub_vals:
                fields[fname] = " | ".join(dict.fromkeys(sub_vals))[:240]
        elif ctag == "multiModelField":
            fname = child.attrib.get("name") or ""
            sub_vals = []
            for sub in child.iter():
                if _strip_ns(sub.tag) == "value" and (sub.text or "").strip():
                    sub_vals.append(sub.text.strip())
            if fname and sub_vals:
                fields[fname] = ", ".join(dict.fromkeys(sub_vals))[:240]
    return fields


def _parse_report_xml(xml_bytes: bytes) -> dict[str, Any]:
    """Parse Cellebrite UFED Physical Analyzer report.xml into structured forensic tables."""
    device_info: dict[str, str] = {}
    case_info: dict[str, str] = {}
    contacts: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    locations: list[dict[str, Any]] = []
    web_history: list[dict[str, Any]] = []
    installed_apps: list[dict[str, Any]] = []
    accounts: list[dict[str, Any]] = []
    wifi_networks: list[dict[str, Any]] = []
    emails: list[dict[str, Any]] = []
    notes: list[dict[str, Any]] = []

    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as exc:
        return {"xml_error": str(exc)}

    # 1. Project / Case / Device metadata
    for elem in root.iter():
        tag = _strip_ns(elem.tag)
        if tag == "metadata":
            sec = (elem.attrib.get("section") or "").lower()
            for item in elem:
                if _strip_ns(item.tag) == "item":
                    k = item.attrib.get("name") or item.attrib.get("key") or ""
                    v = (item.text or "").strip()
                    if k and v:
                        if "case" in sec or "examiner" in sec:
                            case_info[k] = v
                        else:
                            device_info[k] = v
        elif tag == "model":
            mtype = (elem.attrib.get("type") or "").strip()
            deleted = (elem.attrib.get("deleted_state") or "").lower() in ("deleted", "intact_deleted", "true")
            f = _extract_model_fields(elem)
            if not f:
                continue

            if mtype == "Contact" and len(contacts) < 200:
                contacts.append({
                    "name": f.get("Name") or f.get("FullName") or "—",
                    "entries": f.get("Entries") or f.get("Phone") or f.get("Email") or "—",
                    "source": f.get("Source") or "Contacts",
                    "deleted": deleted,
                })
            elif mtype in ("SMS", "MMS", "InstantMessage", "Chat", "Message") and len(messages) < 300:
                messages.append({
                    "type": mtype,
                    "app": f.get("Source") or f.get("Application") or mtype,
                    "direction": f.get("Direction") or f.get("Folder") or "—",
                    "from": f.get("From") or f.get("Sender") or "—",
                    "to": f.get("To") or f.get("Parties") or f.get("Recipients") or "—",
                    "timestamp": f.get("TimeStamp") or f.get("Timestamp") or f.get("Date") or "",
                    "body": (f.get("Body") or f.get("Subject") or f.get("Text") or "")[:300],
                    "deleted": deleted,
                })
            elif mtype == "Call" and len(calls) < 200:
                calls.append({
                    "direction": f.get("Direction") or f.get("Type") or "—",
                    "party": f.get("Parties") or f.get("From") or f.get("To") or f.get("Number") or "—",
                    "duration": f.get("Duration") or "0s",
                    "timestamp": f.get("TimeStamp") or f.get("Timestamp") or "",
                    "status": f.get("Status") or "—",
                    "source": f.get("Source") or "Call Log",
                    "deleted": deleted,
                })
            elif mtype in ("Location", "Journey", "CellTower") and len(locations) < 200:
                locations.append({
                    "lat": f.get("Latitude") or f.get("Position") or "—",
                    "lon": f.get("Longitude") or "—",
                    "timestamp": f.get("TimeStamp") or f.get("Timestamp") or "",
                    "description": f.get("Description") or f.get("Name") or f.get("Category") or "—",
                    "source": f.get("Source") or mtype,
                    "deleted": deleted,
                })
            elif mtype in ("VisitedPage", "WebHistory", "WebBookmark", "SearchedItem") and len(web_history) < 200:
                web_history.append({
                    "url": f.get("Url") or f.get("URL") or f.get("Value") or "—",
                    "title": f.get("Title") or "—",
                    "visits": f.get("VisitCount") or "1",
                    "timestamp": f.get("LastVisited") or f.get("TimeStamp") or "",
                    "browser": f.get("Source") or mtype,
                    "deleted": deleted,
                })
            elif mtype in ("InstalledApplication", "Application") and len(installed_apps) < 250:
                installed_apps.append({
                    "name": f.get("Name") or "—",
                    "identifier": f.get("Identifier") or f.get("PackageName") or "—",
                    "version": f.get("Version") or "—",
                    "install_date": f.get("InstallDate") or f.get("PurchaseDate") or "",
                    "deleted": deleted,
                })
            elif mtype == "UserAccount" and len(accounts) < 100:
                accounts.append({
                    "service": f.get("ServiceType") or f.get("Source") or "Account",
                    "username": f.get("Username") or f.get("Name") or f.get("Email") or "—",
                    "source": f.get("Source") or "—",
                    "deleted": deleted,
                })
            elif mtype == "WirelessNetwork" and len(wifi_networks) < 100:
                wifi_networks.append({
                    "ssid": f.get("SSId") or f.get("SSID") or f.get("Name") or "—",
                    "bssid": f.get("BSSId") or f.get("BSSID") or "—",
                    "security": f.get("SecurityMode") or "—",
                    "last_connected": f.get("LastConnection") or f.get("TimeStamp") or "",
                })
            elif mtype == "Email" and len(emails) < 150:
                emails.append({
                    "from": f.get("From") or "—",
                    "to": f.get("To") or "—",
                    "subject": f.get("Subject") or "—",
                    "timestamp": f.get("TimeStamp") or "",
                    "body": (f.get("Body") or "")[:240],
                    "deleted": deleted,
                })
            elif mtype == "Note" and len(notes) < 100:
                notes.append({
                    "title": f.get("Title") or "Note",
                    "body": (f.get("Body") or f.get("Summary") or "")[:300],
                    "timestamp": f.get("Creation") or f.get("Modification") or "",
                    "deleted": deleted,
                })

    return {
        "device_info": device_info,
        "case_info": case_info,
        "contacts": contacts,
        "messages": messages,
        "calls": calls,
        "locations": locations,
        "web_history": web_history,
        "installed_apps": installed_apps,
        "accounts": accounts,
        "wifi_networks": wifi_networks,
        "emails": emails,
        "notes": notes,
    }


def _probe_sqlite_bytes(raw: bytes, member_name: str) -> dict[str, Any]:
    """Inspect tables, row counts, and SQLite header freelist pages (structural deleted-data indicator)."""
    freelist_pages = 0
    if len(raw) >= 40 and raw[:16] == b"SQLite format 3\x00":
        freelist_pages = int.from_bytes(raw[36:40], "big")
    info: dict[str, Any] = {"path": member_name, "size": len(raw), "freelist_pages": freelist_pages, "tables": []}
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".sqlite") as tf:
            tf.write(raw)
            tmp_path = tf.name
        conn = open_readonly_sqlite(tmp_path, deadline_s=20.0)
        cur = conn.cursor()
        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
        for tbl in tables[:30]:
            try:
                cnt = cur.execute(f'SELECT COUNT(*) FROM "{tbl}"').fetchone()[0]
            except Exception:
                cnt = 0
            info["tables"].append({"name": tbl, "rows": cnt})
        conn.close()
    except Exception as exc:
        info["error"] = str(exc)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    return info


def inspect_ufed_sqlite(path: str, member_path: str, table: str | None = None, limit: int = 100) -> dict[str, Any]:
    """Query tables and rows from a SQLite database inside a UFED ZIP/.ufdr archive."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"UFED image not found: {path}")
    assert_bounded_zip(path)
    with zipfile.ZipFile(path, "r") as zf:
        raw = safe_zip_read(zf, member_path, max_bytes=512 * 1024 * 1024, max_ratio=10000)

    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".sqlite") as tf:
            tf.write(raw)
            tmp_path = tf.name
        conn = open_readonly_sqlite(tmp_path, deadline_s=20.0)
        cur = conn.cursor()
        tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
        target_tbl = table if (table and table in tables) else (tables[0] if tables else None)
        columns: list[str] = []
        rows: list[list[Any]] = []
        if target_tbl:
            cur.execute(f'SELECT * FROM "{target_tbl}" LIMIT ?', (min(max(1, limit), 300),))
            columns = [d[0] for d in (cur.description or [])]
            for r in cur.fetchall():
                rows.append([str(v)[:200] if v is not None else "" for v in r])
        conn.close()
        return {
            "member": member_path,
            "tables": tables,
            "active_table": target_tbl,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
        }
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def extract_ufed_file(path: str, member_path: str) -> tuple[str, bytes]:
    """Extract a single file from a UFED ZIP/.ufdr archive."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"UFED image not found: {path}")
    assert_bounded_zip(path)
    with zipfile.ZipFile(path, "r") as zf:
        data = safe_zip_read(zf, member_path, max_bytes=512 * 1024 * 1024, max_ratio=10000)
    safe_name = os.path.basename(member_path) or "ufed_extracted.bin"
    return safe_name, data


def analyze_ufed_image(path: str) -> dict[str, Any]:
    """Run full Cellebrite UFED forensic analysis (cached by file fingerprint)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"UFED image not found: {path}")
    st = os.stat(path)
    cache_key = f"ufed:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_ufed_uncached(path))


def _analyze_ufed_uncached(path: str) -> dict[str, Any]:
    file_size = os.path.getsize(path)
    det = detect_ufed_image(path)
    fmt = det["format"] or "Cellebrite UFED Image"

    device_info: dict[str, str] = {}
    case_info: dict[str, str] = {}
    ufd_sections: dict[str, Any] = {}
    contacts: list[dict[str, Any]] = []
    messages: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    locations: list[dict[str, Any]] = []
    web_history: list[dict[str, Any]] = []
    installed_apps: list[dict[str, Any]] = []
    accounts: list[dict[str, Any]] = []
    wifi_networks: list[dict[str, Any]] = []
    emails: list[dict[str, Any]] = []
    notes: list[dict[str, Any]] = []
    sqlite_dbs: list[dict[str, Any]] = []
    archive_files: list[str] = []
    alerts: list[dict[str, str]] = []

    if det["kind"] == "ufd":
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            parsed_ufd = _parse_ufd_text(f.read())
        ufd_sections = parsed_ufd.get("sections") or {}
        flat = parsed_ufd.get("flat") or parsed_ufd.get("raw") or {}
        device_info.update(flat)
    elif det["kind"] == "zip":
        assert_bounded_zip(path)
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            archive_files = [zi.filename for zi in infos if not zi.is_dir()][:600]

            # Parse any embedded .ufd descriptor first
            for zi in infos:
                if zi.filename.lower().endswith(".ufd") and zi.file_size <= 512 * 1024:
                    parsed_ufd = _parse_ufd_text(zf.read(zi.filename).decode("utf-8", errors="ignore"))
                    ufd_sections = parsed_ufd.get("sections") or {}
                    device_info.update(parsed_ufd.get("flat") or {})
                    break

            # Parse report.xml (Cellebrite Physical Analyzer XML report)
            for zi in infos:
                if zi.filename.lower().endswith("report.xml") and zi.file_size <= 64 * 1024 * 1024:
                    rx = _parse_report_xml(zf.read(zi.filename))
                    device_info.update(rx.get("device_info") or {})
                    case_info.update(rx.get("case_info") or {})
                    contacts = rx.get("contacts") or []
                    messages = rx.get("messages") or []
                    calls = rx.get("calls") or []
                    locations = rx.get("locations") or []
                    web_history = rx.get("web_history") or []
                    installed_apps = rx.get("installed_apps") or []
                    accounts = rx.get("accounts") or []
                    wifi_networks = rx.get("wifi_networks") or []
                    emails = rx.get("emails") or []
                    notes = rx.get("notes") or []
                    break

            # Discover and probe embedded SQLite databases (up to 15 DBs <= 16 MB each)
            for zi in infos:
                if len(sqlite_dbs) >= 15:
                    break
                if zi.is_dir() or zi.file_size < 100 or zi.file_size > 16 * 1024 * 1024:
                    continue
                low = zi.filename.lower()
                if low.endswith((".db", ".sqlite", ".sqlite3", ".sqlitedb")) or low.endswith("/history"):
                    raw_db = zf.read(zi.filename)
                    if raw_db.startswith(b"SQLite format 3\x00"):
                        sqlite_dbs.append(_probe_sqlite_bytes(raw_db, zi.filename))

    # Build unified chronological mobile timeline
    timeline: list[dict[str, str]] = []
    for m in messages[:80]:
        if m.get("timestamp"):
            timeline.append({"timestamp": m["timestamp"], "type": m["type"], "detail": f"{m['from']} -> {m['to']}: {m['body'][:100]}"})
    for c in calls[:60]:
        if c.get("timestamp"):
            timeline.append({"timestamp": c["timestamp"], "type": "Call", "detail": f"{c['direction']} {c['party']} ({c['duration']})"})
    for w in web_history[:60]:
        if w.get("timestamp"):
            timeline.append({"timestamp": w["timestamp"], "type": "Web", "detail": f"{w['url']} ({w['title']})"})
    for loc in locations[:40]:
        if loc.get("timestamp"):
            timeline.append({"timestamp": loc["timestamp"], "type": "Location", "detail": f"{loc['lat']}, {loc['lon']} ({loc['description']})"})
    timeline.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    # Structural & behavioral mobile forensic anomalies (ZERO keyword lists!)
    # 1. Deleted record ratio (anti-forensics / evidence wiping)
    del_msgs = sum(1 for m in messages if m.get("deleted"))
    del_calls = sum(1 for c in calls if c.get("deleted"))
    del_web = sum(1 for w in web_history if w.get("deleted"))
    total_del = del_msgs + del_calls + del_web
    if total_del > 0:
        alerts.append({
            "severity": "high",
            "type": "structural:deleted_records",
            "detail": f"Recovered {total_del} deleted record(s) (messages={del_msgs}, calls={del_calls}, web={del_web}) from UFED structures.",
        })

    # 2. SQLite freelist pages (structural unallocated/deleted database pages — zero keywords)
    freelist_dbs = [db for db in sqlite_dbs if (db.get("freelist_pages") or 0) > 0]
    if freelist_dbs:
        total_fl = sum(db["freelist_pages"] for db in freelist_dbs)
        alerts.append({
            "severity": "medium",
            "type": "structural:sqlite_freelist",
            "detail": f"{len(freelist_dbs)} SQLite database(s) contain {total_fl} unallocated freelist page(s) (potential deleted records recoverable via carving).",
        })

    # 3. Relational graph anomaly: communications with parties absent from the device's Contacts book
    known_contact_tokens = set()
    for ct in contacts:
        for tok in re.findall(r"[0-9+]{6,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", str(ct.get("entries") or "")):
            known_contact_tokens.add(tok.lower())
    if known_contact_tokens and (messages or calls):
        unsaved_parties: set[str] = set()
        for m in messages:
            for party in (m.get("from", ""), m.get("to", "")):
                for tok in re.findall(r"[0-9+]{6,}|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", str(party)):
                    if tok.lower() not in known_contact_tokens and tok != device_info.get("MSISDN"):
                        unsaved_parties.add(tok)
        if unsaved_parties:
            alerts.append({
                "severity": "info",
                "type": "graph:unsaved_correspondents",
                "detail": f"{len(unsaved_parties)} communicating identifier(s) do not exist in Contacts: {', '.join(sorted(unsaved_parties)[:6])}",
            })

    return {
        "filename": os.path.basename(path),
        "file_size": file_size,
        "format": fmt,
        "kind": det["kind"],
        "device_info": device_info,
        "case_info": case_info,
        "ufd_sections": ufd_sections,
        "contacts": contacts,
        "messages": messages,
        "calls": calls,
        "locations": locations,
        "web_history": web_history,
        "installed_apps": installed_apps,
        "accounts": accounts,
        "wifi_networks": wifi_networks,
        "emails": emails,
        "notes": notes,
        "sqlite_dbs": sqlite_dbs,
        "archive_files": archive_files,
        "timeline": timeline[:120],
        "alerts": alerts,
        "summary": {
            "contact_count": len(contacts),
            "message_count": len(messages),
            "call_count": len(calls),
            "location_count": len(locations),
            "web_count": len(web_history),
            "app_count": len(installed_apps),
            "account_count": len(accounts),
            "wifi_count": len(wifi_networks),
            "sqlite_count": len(sqlite_dbs),
            "file_count": len(archive_files),
            "alert_count": len(alerts),
        },
    }
