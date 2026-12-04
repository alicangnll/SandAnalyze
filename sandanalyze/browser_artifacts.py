"""Pure-Python Browser Forensics Engine (Chrome / Edge / Firefox / Safari).

Parses browser SQLite databases (read-only via immutable URI) & extension manifests
with zero external dependencies:
- Chromium (Chrome / Edge / Brave / Opera):
  * `History` (`urls`, `visits`, `downloads`, `downloads_url_chains`, `keyword_search_terms`)
  * `Cookies` (`cookies`)
  * `Login Data` (`logins` metadata & encryption scheme `v10`/`v11`/`DPAPI`)
  * Extension `manifest.json` (permissions audit)
- Mozilla Firefox:
  * `places.sqlite` (`moz_places`, `moz_historyvisits`, `moz_annos`, `moz_bookmarks`)
  * `cookies.sqlite` (`moz_cookies`)
  * `formhistory.sqlite` (`moz_formhistory`)
- Apple Safari:
  * `History.db` (`history_items`, `history_visits`)
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import urllib.parse
from typing import Any

from sandanalyze.cache import API_ANALYSIS_CACHE

_SQLITE_MAGIC = b"SQLite format 3\x00"
_DANGEROUS_DL_EXTS = (
    ".exe", ".dll", ".msi", ".msix", ".ps1", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".hta", ".scr", ".lnk", ".iso", ".img", ".vhd", ".vhdx",
    ".dmg", ".pkg", ".apk", ".jar", ".sh", ".elf",
)
_HIGH_RISK_EXT_PERMS = {
    "<all_urls>", "http://*/*", "https://*/*", "*://*/*",
    "webRequest", "webRequestBlocking", "declarativeNetRequest",
    "cookies", "nativeMessaging", "debugger", "proxy", "clipboardRead",
    "downloads", "history", "tabs", "management",
}
_IPV4_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _webkit_ts_iso(us: Any) -> str:
    """Chromium WebKit timestamp: microseconds since 1601-01-01 UTC."""
    try:
        v = int(us or 0)
        if v <= 0:
            return ""
        unix_s = (v / 1_000_000.0) - 11_644_473_600.0
        if unix_s < 0 or unix_s > 4_102_444_800:
            return ""
        return datetime.datetime.fromtimestamp(unix_s, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _prtime_iso(us: Any) -> str:
    """Mozilla PRTime: microseconds since 1970-01-01 UTC."""
    try:
        v = int(us or 0)
        if v <= 0:
            return ""
        unix_s = v / 1_000_000.0
        if unix_s < 0 or unix_s > 4_102_444_800:
            return ""
        return datetime.datetime.fromtimestamp(unix_s, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _cocoa_ts_iso(sec: Any) -> str:
    """Apple CoreData/Cocoa timestamp: seconds since 2001-01-01 UTC."""
    try:
        v = float(sec or 0)
        if v <= 0:
            return ""
        unix_s = v + 978_307_200.0
        if unix_s < 0 or unix_s > 4_102_444_800:
            return ""
        return datetime.datetime.fromtimestamp(unix_s, tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ""


def _open_ro_sqlite(path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(os.path.abspath(path)) + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True, timeout=5.0)


def _sqlite_tables(conn: sqlite3.Connection) -> set[str]:
    cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    return {str(r[0]) for r in cur.fetchall() if r and r[0]}


def detect_browser_artifact(path: str, head: bytes | None = None) -> dict[str, Any]:
    """Detect whether a file is a Chromium/Firefox/Safari SQLite database or browser extension manifest."""
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(512)
        except OSError:
            head = b""

    bname = os.path.basename(path).lower()
    if len(head) >= 16 and head[:16] == _SQLITE_MAGIC:
        try:
            conn = _open_ro_sqlite(path)
            try:
                tables = _sqlite_tables(conn)
            finally:
                conn.close()
        except Exception:
            return {"is_browser": False, "kind": "", "browser": "", "format": ""}

        if {"urls", "visits"} <= tables or ("downloads" in tables and "urls" in tables):
            return {"is_browser": True, "kind": "chromium_history", "browser": "Chromium (Chrome/Edge)", "format": "Chromium Browser History DB"}
        if "cookies" in tables and not ({"moz_cookies"} & tables):
            # Verify Chromium cookies schema
            try:
                conn = _open_ro_sqlite(path)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(cookies)").fetchall()}
                conn.close()
                if "host_key" in cols and "name" in cols:
                    return {"is_browser": True, "kind": "chromium_cookies", "browser": "Chromium (Chrome/Edge)", "format": "Chromium Cookies DB"}
            except Exception:
                pass
        if "logins" in tables:
            try:
                conn = _open_ro_sqlite(path)
                cols = {r[1] for r in conn.execute("PRAGMA table_info(logins)").fetchall()}
                conn.close()
                if "origin_url" in cols and "username_value" in cols:
                    return {"is_browser": True, "kind": "chromium_logins", "browser": "Chromium (Chrome/Edge)", "format": "Chromium Login Data DB"}
            except Exception:
                pass
        if {"moz_places", "moz_historyvisits"} <= tables:
            return {"is_browser": True, "kind": "firefox_places", "browser": "Mozilla Firefox", "format": "Firefox Places History DB"}
        if "moz_cookies" in tables:
            return {"is_browser": True, "kind": "firefox_cookies", "browser": "Mozilla Firefox", "format": "Firefox Cookies DB"}
        if "moz_formhistory" in tables:
            return {"is_browser": True, "kind": "firefox_forms", "browser": "Mozilla Firefox", "format": "Firefox Form History DB"}
        if {"history_items", "history_visits"} <= tables:
            return {"is_browser": True, "kind": "safari_history", "browser": "Apple Safari", "format": "Safari History.db"}

    if bname == "manifest.json" or (bname.endswith(".json") and b'"manifest_version"' in head):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                obj = json.loads(f.read(256 * 1024))
            if isinstance(obj, dict) and "manifest_version" in obj and ("name" in obj or "permissions" in obj):
                return {"is_browser": True, "kind": "browser_extension", "browser": "Browser Extension", "format": "Browser Extension manifest.json"}
        except Exception:
            pass

    return {"is_browser": False, "kind": "", "browser": "", "format": ""}


def _analyze_url_anomalies(
    urls: list[dict[str, Any]],
    downloads: list[dict[str, Any]],
) -> list[dict[str, str]]:
    anomalies: list[dict[str, str]] = []
    dangerous_dls: list[str] = []
    ip_dls: list[str] = []
    suspicious_schemes: list[str] = []

    for dl in downloads:
        tpath = str(dl.get("target_path") or "").lower()
        dl_url = str(dl.get("url") or "")
        if any(tpath.endswith(ext) for ext in _DANGEROUS_DL_EXTS):
            dangerous_dls.append(os.path.basename(tpath) or tpath)
        host = urllib.parse.urlparse(dl_url).hostname or ""
        if _IPV4_HOST_RE.match(host):
            ip_dls.append(f"{host} -> {os.path.basename(tpath) or dl_url[:60]}")

    for u in urls:
        raw_u = str(u.get("url") or "")
        low = raw_u.lower()
        if low.startswith(("file://", "javascript:", "data:text/html")):
            suspicious_schemes.append(raw_u[:100])

    if dangerous_dls:
        anomalies.append({
            "severity": "high",
            "category": "dangerous_download",
            "title": f"{len(dangerous_dls)} Executable / Script Download(s) Recorded",
            "detail": ", ".join(dangerous_dls[:10]),
        })
    if ip_dls:
        anomalies.append({
            "severity": "high",
            "category": "direct_ip_download",
            "title": f"{len(ip_dls)} Download(s) Directly From Raw IPv4 Host",
            "detail": " | ".join(ip_dls[:6]),
        })
    if suspicious_schemes:
        anomalies.append({
            "severity": "medium",
            "category": "suspicious_url_scheme",
            "title": f"{len(suspicious_schemes)} Non-HTTP Local/Script URL Entry(ies)",
            "detail": " | ".join(suspicious_schemes[:5]),
        })
    return anomalies


def _parse_chromium_history(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    tables = _sqlite_tables(conn)
    urls: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    searches: list[dict[str, Any]] = []

    try:
        q = (
            "SELECT u.url, u.title, u.visit_count, u.last_visit_time "
            "FROM urls u ORDER BY u.last_visit_time DESC LIMIT ?"
        )
        for url, title, vcnt, lvt in conn.execute(q, (max_rows,)):
            urls.append({
                "url": str(url or ""),
                "title": str(title or "")[:160],
                "visit_count": int(vcnt or 0),
                "last_visit_utc": _webkit_ts_iso(lvt),
            })
    except Exception:
        pass

    if "downloads" in tables:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(downloads)").fetchall()}
        path_col = "target_path" if "target_path" in cols else ("current_path" if "current_path" in cols else "''")
        url_expr = "tab_url" if "tab_url" in cols else "''"
        has_chain = "downloads_url_chains" in tables
        try:
            if has_chain:
                q = (
                    f"SELECT d.id, d.{path_col}, d.total_bytes, d.start_time, d.end_time, d.state, "
                    f"COALESCE((SELECT c.url FROM downloads_url_chains c WHERE c.id = d.id ORDER BY c.chain_index DESC LIMIT 1), d.{url_expr}) "
                    "FROM downloads d ORDER BY d.start_time DESC LIMIT ?"
                )
            else:
                q = f"SELECT d.id, d.{path_col}, d.total_bytes, d.start_time, d.end_time, d.state, d.{url_expr} FROM downloads d ORDER BY d.start_time DESC LIMIT ?"
            for did, tpath, tbytes, st_t, en_t, state, durl in conn.execute(q, (max_rows,)):
                downloads.append({
                    "id": did,
                    "target_path": str(tpath or ""),
                    "url": str(durl or ""),
                    "total_bytes": int(tbytes or 0),
                    "start_utc": _webkit_ts_iso(st_t),
                    "end_utc": _webkit_ts_iso(en_t),
                    "state": state,
                })
        except Exception:
            pass

    if "keyword_search_terms" in tables:
        try:
            q = (
                "SELECT k.term, u.url, u.last_visit_time "
                "FROM keyword_search_terms k LEFT JOIN urls u ON k.url_id = u.id "
                "ORDER BY u.last_visit_time DESC LIMIT ?"
            )
            for term, url, lvt in conn.execute(q, (min(max_rows, 150),)):
                searches.append({
                    "term": str(term or "")[:180],
                    "url": str(url or "")[:200],
                    "timestamp_utc": _webkit_ts_iso(lvt),
                })
        except Exception:
            pass

    anomalies = _analyze_url_anomalies(urls, downloads)
    return {
        "urls": urls,
        "downloads": downloads,
        "searches": searches,
        "cookies": [],
        "logins": [],
        "extensions": [],
        "anomalies": anomalies,
        "summary": {
            "url_count": len(urls),
            "download_count": len(downloads),
            "search_count": len(searches),
            "anomaly_count": len(anomalies),
        },
    }


def _parse_chromium_cookies(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(cookies)").fetchall()}
    sel_enc = "encrypted_value" if "encrypted_value" in cols else "''"
    sel_val = "value" if "value" in cols else "''"
    sel_sec = "is_secure" if "is_secure" in cols else "0"
    sel_http = "is_httponly" if "is_httponly" in cols else "0"
    sel_last = "last_access_utc" if "last_access_utc" in cols else "creation_utc"
    cookies: list[dict[str, Any]] = []
    try:
        q = (
            f"SELECT host_key, name, path, {sel_sec}, {sel_http}, creation_utc, {sel_last}, expires_utc, {sel_val}, {sel_enc} "
            f"FROM cookies ORDER BY {sel_last} DESC LIMIT ?"
        )
        for host, name, cpath, is_sec, is_ho, c_utc, la_utc, ex_utc, val, enc in conn.execute(q, (max_rows,)):
            enc_scheme = "plaintext"
            if isinstance(enc, (bytes, bytearray)) and enc:
                if enc[:3] in (b"v10", b"v11", b"v20"):
                    enc_scheme = enc[:3].decode("ascii")
                elif enc[:4] == b"\x01\x00\x00\x00":
                    enc_scheme = "DPAPI"
                else:
                    enc_scheme = "encrypted"
            cookies.append({
                "host": str(host or ""),
                "name": str(name or ""),
                "path": str(cpath or "/"),
                "is_secure": bool(is_sec),
                "is_httponly": bool(is_ho),
                "created_utc": _webkit_ts_iso(c_utc),
                "last_access_utc": _webkit_ts_iso(la_utc),
                "expires_utc": _webkit_ts_iso(ex_utc),
                "encryption": enc_scheme,
                "has_plaintext": bool(val),
            })
    except Exception:
        pass
    return {
        "urls": [],
        "downloads": [],
        "searches": [],
        "cookies": cookies,
        "logins": [],
        "extensions": [],
        "anomalies": [],
        "summary": {"cookie_count": len(cookies), "anomaly_count": 0},
    }


def _parse_chromium_logins(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    cols = {r[1] for r in conn.execute("PRAGMA table_info(logins)").fetchall()}
    sel_times = "times_used" if "times_used" in cols else "0"
    sel_created = "date_created" if "date_created" in cols else "0"
    sel_last = "date_last_used" if "date_last_used" in cols else "0"
    logins: list[dict[str, Any]] = []
    anomalies: list[dict[str, str]] = []
    http_creds = 0
    try:
        q = (
            f"SELECT origin_url, action_url, username_value, password_value, {sel_created}, {sel_last}, {sel_times} "
            f"FROM logins ORDER BY {sel_created} DESC LIMIT ?"
        )
        for orig, act, user, pwd, dc, dl, tu in conn.execute(q, (max_rows,)):
            scheme = "empty"
            if isinstance(pwd, (bytes, bytearray)) and pwd:
                if pwd[:3] in (b"v10", b"v11", b"v20"):
                    scheme = pwd[:3].decode("ascii")
                elif pwd[:4] == b"\x01\x00\x00\x00":
                    scheme = "DPAPI"
                else:
                    scheme = "encrypted"
            orig_s = str(orig or "")
            if orig_s.lower().startswith("http://"):
                http_creds += 1
            logins.append({
                "origin_url": orig_s,
                "action_url": str(act or ""),
                "username": str(user or ""),
                "password_scheme": scheme,
                "created_utc": _webkit_ts_iso(dc),
                "last_used_utc": _webkit_ts_iso(dl),
                "times_used": int(tu or 0),
            })
    except Exception:
        pass
    if http_creds:
        anomalies.append({
            "severity": "medium",
            "category": "plaintext_http_credentials",
            "title": f"{http_creds} Stored Credential(s) for Unencrypted HTTP Origin",
            "detail": "Saved browser login entries target plaintext http:// origins.",
        })
    return {
        "urls": [],
        "downloads": [],
        "searches": [],
        "cookies": [],
        "logins": logins,
        "extensions": [],
        "anomalies": anomalies,
        "summary": {"login_count": len(logins), "anomaly_count": len(anomalies)},
    }


def _parse_firefox_places(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    tables = _sqlite_tables(conn)
    urls: list[dict[str, Any]] = []
    downloads: list[dict[str, Any]] = []
    try:
        q = (
            "SELECT p.url, p.title, p.visit_count, p.last_visit_date "
            "FROM moz_places p ORDER BY p.last_visit_date DESC LIMIT ?"
        )
        for url, title, vcnt, lvd in conn.execute(q, (max_rows,)):
            urls.append({
                "url": str(url or ""),
                "title": str(title or "")[:160],
                "visit_count": int(vcnt or 0),
                "last_visit_utc": _prtime_iso(lvd),
            })
    except Exception:
        pass

    if {"moz_annos", "moz_anno_attributes"} <= tables:
        try:
            q = (
                "SELECT p.url, a.content, a.dateAdded "
                "FROM moz_annos a "
                "JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id "
                "JOIN moz_places p ON a.place_id = p.id "
                "WHERE attr.name = 'downloads/destinationFileURI' "
                "ORDER BY a.dateAdded DESC LIMIT ?"
            )
            for durl, dest_uri, dadded in conn.execute(q, (max_rows,)):
                downloads.append({
                    "target_path": urllib.parse.unquote(str(dest_uri or "").replace("file://", "")),
                    "url": str(durl or ""),
                    "total_bytes": 0,
                    "start_utc": _prtime_iso(dadded),
                    "end_utc": "",
                    "state": "recorded",
                })
        except Exception:
            pass

    anomalies = _analyze_url_anomalies(urls, downloads)
    return {
        "urls": urls,
        "downloads": downloads,
        "searches": [],
        "cookies": [],
        "logins": [],
        "extensions": [],
        "anomalies": anomalies,
        "summary": {"url_count": len(urls), "download_count": len(downloads), "anomaly_count": len(anomalies)},
    }


def _parse_firefox_cookies(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    cookies: list[dict[str, Any]] = []
    try:
        q = "SELECT host, name, path, isSecure, isHttpOnly, creationTime, lastAccessed, expiry FROM moz_cookies ORDER BY lastAccessed DESC LIMIT ?"
        for host, name, cpath, is_sec, is_ho, c_t, la_t, exp_s in conn.execute(q, (max_rows,)):
            exp_iso = ""
            try:
                if exp_s and int(exp_s) > 0:
                    exp_iso = datetime.datetime.fromtimestamp(int(exp_s), tz=datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            except Exception:
                pass
            cookies.append({
                "host": str(host or ""),
                "name": str(name or ""),
                "path": str(cpath or "/"),
                "is_secure": bool(is_sec),
                "is_httponly": bool(is_ho),
                "created_utc": _prtime_iso(c_t),
                "last_access_utc": _prtime_iso(la_t),
                "expires_utc": exp_iso,
                "encryption": "sqlite_plaintext",
                "has_plaintext": True,
            })
    except Exception:
        pass
    return {
        "urls": [], "downloads": [], "searches": [], "cookies": cookies, "logins": [], "extensions": [],
        "anomalies": [], "summary": {"cookie_count": len(cookies), "anomaly_count": 0},
    }


def _parse_firefox_forms(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    searches: list[dict[str, Any]] = []
    try:
        q = "SELECT fieldname, value, timesUsed, lastUsed FROM moz_formhistory ORDER BY lastUsed DESC LIMIT ?"
        for fn, val, tu, lu in conn.execute(q, (max_rows,)):
            searches.append({
                "term": f"{fn}={val}"[:180],
                "url": f"times_used={tu}",
                "timestamp_utc": _prtime_iso(lu),
            })
    except Exception:
        pass
    return {
        "urls": [], "downloads": [], "searches": searches, "cookies": [], "logins": [], "extensions": [],
        "anomalies": [], "summary": {"search_count": len(searches), "anomaly_count": 0},
    }


def _parse_safari_history(conn: sqlite3.Connection, max_rows: int) -> dict[str, Any]:
    urls: list[dict[str, Any]] = []
    try:
        q = (
            "SELECT i.url, v.title, i.visit_count, v.visit_time "
            "FROM history_visits v JOIN history_items i ON v.history_item = i.id "
            "ORDER BY v.visit_time DESC LIMIT ?"
        )
        for url, title, vcnt, vtime in conn.execute(q, (max_rows,)):
            urls.append({
                "url": str(url or ""),
                "title": str(title or "")[:160],
                "visit_count": int(vcnt or 0),
                "last_visit_utc": _cocoa_ts_iso(vtime),
            })
    except Exception:
        pass
    anomalies = _analyze_url_anomalies(urls, [])
    return {
        "urls": urls, "downloads": [], "searches": [], "cookies": [], "logins": [], "extensions": [],
        "anomalies": anomalies, "summary": {"url_count": len(urls), "anomaly_count": len(anomalies)},
    }


def _parse_extension_manifest(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        obj = json.loads(f.read(512 * 1024))
    perms = list(obj.get("permissions") or []) + list(obj.get("host_permissions") or [])
    perms_str = [str(p) for p in perms]
    risky = [p for p in perms_str if p in _HIGH_RISK_EXT_PERMS or "<all_urls>" in p or "*://*/*" in p]
    anomalies: list[dict[str, str]] = []
    if risky:
        anomalies.append({
            "severity": "high" if any(x in risky for x in ("<all_urls>", "nativeMessaging", "debugger", "cookies", "webRequestBlocking")) else "medium",
            "category": "extension_high_risk_permissions",
            "title": f"Browser Extension Requests {len(risky)} High-Privilege Permission(s)",
            "detail": ", ".join(risky[:12]),
        })
    ext_rec = {
        "name": str(obj.get("name") or os.path.basename(path)),
        "version": str(obj.get("version") or ""),
        "manifest_version": obj.get("manifest_version"),
        "description": str(obj.get("description") or "")[:200],
        "permissions": perms_str,
        "high_risk_permissions": risky,
        "content_scripts": len(obj.get("content_scripts") or []),
        "background": bool(obj.get("background")),
    }
    return {
        "urls": [], "downloads": [], "searches": [], "cookies": [], "logins": [],
        "extensions": [ext_rec],
        "anomalies": anomalies,
        "summary": {"extension_count": 1, "permission_count": len(perms_str), "high_risk_count": len(risky), "anomaly_count": len(anomalies)},
    }


def analyze_browser_artifact(path: str, max_rows: int = 300) -> dict[str, Any]:
    """Analyze a Chromium, Firefox, or Safari browser database or extension manifest (cached)."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Browser artifact not found: {path}")
    st = os.stat(path)
    cache_key = f"browser:{os.path.abspath(path)}:{st.st_size}:{st.st_mtime_ns}:{max_rows}"
    return API_ANALYSIS_CACHE.get_or_compute(cache_key, lambda: _analyze_browser_uncached(path, max_rows))


def _analyze_browser_uncached(path: str, max_rows: int) -> dict[str, Any]:
    det = detect_browser_artifact(path)
    if not det["is_browser"]:
        raise ValueError("Unsupported or unrecognized browser artifact (supported: Chrome/Edge History/Cookies/Login Data, Firefox places/cookies/formhistory, Safari History.db, extension manifest.json)")
    kind = det["kind"]
    if kind == "browser_extension":
        res = _parse_extension_manifest(path)
    else:
        conn = _open_ro_sqlite(path)
        try:
            if kind == "chromium_history":
                res = _parse_chromium_history(conn, max_rows)
            elif kind == "chromium_cookies":
                res = _parse_chromium_cookies(conn, max_rows)
            elif kind == "chromium_logins":
                res = _parse_chromium_logins(conn, max_rows)
            elif kind == "firefox_places":
                res = _parse_firefox_places(conn, max_rows)
            elif kind == "firefox_cookies":
                res = _parse_firefox_cookies(conn, max_rows)
            elif kind == "firefox_forms":
                res = _parse_firefox_forms(conn, max_rows)
            elif kind == "safari_history":
                res = _parse_safari_history(conn, max_rows)
            else:
                raise ValueError(f"Unknown browser artifact kind: {kind}")
        finally:
            conn.close()

    # Collect unique domains for pivoting & summary
    domains: set[str] = set()
    for u in res.get("urls", []):
        h = urllib.parse.urlparse(u.get("url", "")).hostname
        if h and "." in h:
            domains.add(h.lower())
    for dl in res.get("downloads", []):
        h = urllib.parse.urlparse(dl.get("url", "")).hostname
        if h and "." in h:
            domains.add(h.lower())
    for ck in res.get("cookies", []):
        h = str(ck.get("host") or "").lstrip(".").lower()
        if h and "." in h:
            domains.add(h)
    for lg in res.get("logins", []):
        h = urllib.parse.urlparse(lg.get("origin_url", "")).hostname
        if h and "." in h:
            domains.add(h.lower())

    res.update({
        "filename": os.path.basename(path),
        "kind": kind,
        "browser": det["browser"],
        "format": det["format"],
        "domains": sorted(domains)[:200],
        "meta": {"file_size": os.path.getsize(path), "browser": det["browser"], "unique_domains": len(domains)},
    })
    return res
