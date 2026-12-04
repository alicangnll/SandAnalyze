"""Unified Super Timeline Engine (Plaso / Timesketch-style).

Aggregates chronological UTC forensic events across ALL SandAnalyze DFIR engines:
- RAM Forensics (EPROCESS CreateTime, Kernel Sockets, Registry Hive LastWrite, PE CompileTime)
- PCAP / PCAPNG (DNS, HTTP, TLS Handshakes, Flows)
- Cellebrite UFED (SMS/Chats, Calls, Web History, GPS Locations)
- Docker / OCI (Layer build history, image creation)
- Windows Artifacts ($MFT Created/Modified/Timestomped, regf Key LastWrite, Prefetch, LNK, EVTX)
"""

from __future__ import annotations

import os
from typing import Any


def _collect_events_from_inspection(filename: str, insp: dict[str, Any]) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []

    def _add(ts: str, source: str, category: str, detail: str, severity: str = "info") -> None:
        if ts and len(ts) >= 10:
            events.append({
                "timestamp": ts,
                "sample": filename,
                "source": source,
                "category": category,
                "severity": severity,
                "detail": str(detail or ""),
            })

    # 1. RAM Forensics
    mf = insp.get("memory_forensics")
    if mf:
        for p in mf.get("processes", []):
            _add(p.get("create_time", ""), "RAM", "Process Create", f"{p['name']} (PID={p.get('pid')}, PPID={p.get('ppid')}) @ {p['offset']}")
        for c in (mf.get("network") or {}).get("connections", []):
            _add(c.get("create_time", ""), "RAM", "Socket", f"{c['proto']} {c['state']} {c['local_ip']}:{c['local_port']} ({c['process']} [{c.get('pid')}])", c.get("risk", "info"))
        for h in mf.get("hives", []):
            _add(h.get("last_write_utc", ""), "RAM", "Registry Hive", f"{h.get('hive_type')}: {h.get('name')} @ {h.get('offset')}")

    # 2. PCAP / PCAPNG
    pc = insp.get("pcap_info") or insp.get("pcap_analysis")
    if pc:
        for d in pc.get("dns", []):
            ts = d.get("ts") or d.get("timestamp", "")
            ans = ", ".join(d.get("answers") or [])
            sev = "high" if (d.get("anomaly") or (d.get("label_entropy") or 0) >= 3.85) else "info"
            _add(ts, "PCAP", "DNS", f"{d.get('kind', 'QUERY')} {d.get('qtype', '')} {d.get('qname', '')}{(' -> ' + ans) if ans else ''}", sev)
        for t in pc.get("tls", []):
            ts = t.get("ts") or t.get("timestamp", "")
            ja4_part = f", JA4={t['ja4']}" if t.get("ja4") else ""
            ja4s_part = f", JA4S={t['ja4s']}" if t.get("ja4s") else ""
            _add(ts, "PCAP", "TLS", f"SNI={t.get('sni') or '—'} ({t.get('tls_version', '')}, JA3={str(t.get('ja3', ''))}{ja4_part}{ja4s_part})")
        for h in pc.get("http", []):
            ts = h.get("ts") or h.get("timestamp", "")
            req_line = h.get("first_line") or f"{h.get('method', '')} {h.get('uri', '')}".strip()
            _add(ts, "PCAP", "HTTP", f"{h.get('host', '')}: {req_line}")
        for s in pc.get("smb", [])[:150]:
            ts = s.get("timestamp", "")
            sdet = s.get("share_path") or s.get("filename") or s.get("file_id", "")[:12]
            _add(ts, "PCAP", "SMB", f"{s.get('command', '')} {s.get('src_ip', '')} -> {s.get('dst_ip', '')} {sdet}".strip())
        for ae in pc.get("auth", [])[:150]:
            ts = ae.get("timestamp", "")
            sev = "high" if (ae.get("ntlm_version") == "NTLMv1" or 23 in (ae.get("etypes") or [])) else "info"
            _add(ts, "PCAP", ae.get("protocol", "Auth"), f"{ae.get('stage', '')} {ae.get('domain', '')}\\{ae.get('username', '')} {ae.get('detail', '')}".strip(), sev)

    # 3. Cellebrite UFED
    uf = insp.get("ufed_info")
    if uf:
        for ev in uf.get("timeline", []):
            _add(ev.get("timestamp", ""), "UFED", ev.get("type", "Mobile"), ev.get("detail", ""))

    # 4. Docker / OCI
    dk = insp.get("docker_info")
    if dk:
        for h in dk.get("history", []):
            _add(h.get("created", ""), "Docker", "Layer Build", f"Layer #{h['index']}: {h.get('created_by', '')}")

    # 5. Windows Artifacts (regf + Shimcache/Amcache/Shellbags, $MFT, Prefetch, LNK, EVTX, $UsnJrnl, JumpLists)
    wa = insp.get("win_artifact_info")
    if wa:
        k = wa.get("kind")
        if k == "regf":
            for ky in wa.get("keys", [])[:200]:
                _add(ky.get("last_write_utc", ""), "Registry", "Key LastWrite", f"{ky['path']} ({len(ky.get('values', []))} values)")
            for sc in wa.get("shimcache", [])[:150]:
                _add(sc.get("last_modified_utc", ""), "Shimcache", "Execution/Mod", sc.get("path", ""))
            for am in wa.get("amcache", [])[:150]:
                _add(am.get("last_write_utc", ""), "Amcache", "File Entry", f"{am.get('path', '')} (SHA1={am.get('sha1', '')})")
            for sb in wa.get("shellbags", [])[:150]:
                _add(sb.get("modified_utc") or sb.get("key_last_write_utc", ""), "Shellbags", sb.get("type", "Folder"), f"{sb.get('name', '')} ({sb.get('key_path', '')})")
        elif k == "shimcache":
            for sc in wa.get("shimcache", [])[:200]:
                _add(sc.get("last_modified_utc", ""), "Shimcache", "Execution/Mod", sc.get("path", ""))
        elif k == "mft":
            for rec in wa.get("records", [])[:300]:
                sev = "high" if rec.get("timestomp") else ("medium" if rec.get("deleted") else "info")
                _add(rec.get("si_created", ""), "$MFT", "File Created", f"{rec['name']} (size={rec['size']}){' [DELETED]' if rec.get('deleted') else ''}{' [' + rec['timestomp'] + ']' if rec.get('timestomp') else ''}", sev)
        elif k == "usnjrnl":
            for rec in wa.get("records", [])[:250]:
                rs = ",".join(rec.get("reasons") or [])
                sev = "medium" if "FILE_DELETE" in rs else "info"
                _add(rec.get("timestamp_utc", ""), "USN Journal", rs or "USN", f"{rec.get('filename', '')} (MFT#{rec.get('mft_entry')})", sev)
        elif k == "jumplist":
            for dl in wa.get("destlist", [])[:100]:
                _add(dl.get("last_access_utc", ""), "JumpList", "DestList Access", f"{dl.get('path', '')} ({dl.get('hostname', '')})")
            for ent in wa.get("entries", [])[:100]:
                _add(ent.get("written_utc") or ent.get("created_utc", ""), "JumpList", "LNK Entry", f"{ent.get('target_path', '')} {ent.get('arguments', '')}".strip())
        elif k == "prefetch":
            meta = wa.get("meta") or {}
            for rt in meta.get("last_run_times", []):
                _add(rt, "Prefetch", "Execution", f"{meta.get('executable')} (run_count={meta.get('run_count')})")
        elif k == "lnk":
            meta = wa.get("meta") or {}
            _add(meta.get("written_utc", "") or meta.get("created_utc", ""), "LNK", "Shortcut", f"{meta.get('target_path')} {meta.get('arguments', '')}")
        elif k == "evtx":
            for ev in wa.get("events", [])[:200]:
                _add(ev.get("timestamp_utc", ""), "EVTX", f"Record #{ev['record_id']}", ev.get("preview", ""))

    # 5b. Browser Forensics (Chrome/Edge, Firefox, Safari)
    br = insp.get("browser_info")
    if br:
        bsrc = br.get("browser", "Browser")
        for u in br.get("urls", [])[:150]:
            _add(u.get("last_visit_utc", ""), bsrc, "URL Visit", f"{u.get('url', '')} ({u.get('title', '')})")
        for dl in br.get("downloads", [])[:100]:
            _add(dl.get("start_utc", ""), bsrc, "Download", f"{dl.get('target_path', '')} <- {dl.get('url', '')}", "medium")
        for lg in br.get("logins", [])[:100]:
            _add(lg.get("last_used_utc") or lg.get("created_utc", ""), bsrc, "Saved Login", f"{lg.get('username', '')} @ {lg.get('origin_url', '')}")

    # 6. Binary Compile Timestamp (PE)
    if insp.get("compile_time") and not mf:
        _add(str(insp["compile_time"]), "Binary", "PE CompileTime", f"{filename} ({insp.get('format', '')} {insp.get('arch', '')})")

    return events


def build_super_timeline(paths: list[tuple[str, str]], limit: int = 500) -> dict[str, Any]:
    """Build a unified chronological UTC Super Timeline across one or more sample files."""
    from sandanalyze.inspector import inspect_binary

    all_events: list[dict[str, Any]] = []
    sources_seen: set[str] = set()
    for label, fpath in paths:
        if not os.path.isfile(fpath):
            continue
        try:
            insp = inspect_binary(fpath)
            evs = _collect_events_from_inspection(label, insp)
            for e in evs:
                sources_seen.add(e["source"])
            all_events.extend(evs)
        except Exception:
            continue

    all_events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
    return {
        "total_events": len(all_events),
        "sources": sorted(sources_seen),
        "events": all_events[:limit],
    }
