"""Pure-Python Multi-Sample Case Entity Correlation / Pivot Graph Engine.

Links all samples across workspace directories (`uploads/`, `exefiles/`) by shared:
- PE Rich Header MD5 (`DanS` toolchain fingerprint)
- PE Imphash
- CTPH Fuzzy Hash similarity (>= 55% polymorphic variant edges)
- Network observables (IPv4s, Domains, URLs) & exact SHA-256 duplicates
"""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any

from sandanalyze.pe_fingerprint import compare_fuzzy_hashes, compute_fuzzy_hash, parse_pe_rich_header

try:
    import pefile
except Exception:
    pefile = None  # type: ignore

_IPV4_RE = re.compile(rb"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_URL_HOST_RE = re.compile(rb"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,12})(?::\d+)?/")


def _extract_fast_entities(path: str) -> dict[str, Any]:
    size = os.path.getsize(path)
    read_lim = min(size, 4 * 1024 * 1024)
    with open(path, "rb") as f:
        data = f.read(read_lim)

    sha256 = hashlib.sha256(data).hexdigest() if size <= 4 * 1024 * 1024 else ""
    fuzzy = compute_fuzzy_hash(data) if 64 <= size <= 8 * 1024 * 1024 else ""
    rich_md5 = ""
    imphash = ""

    if data[:2] == b"MZ":
        rh = parse_pe_rich_header(data)
        if rh and rh.get("rich_md5"):
            rich_md5 = rh["rich_md5"]
        if pefile is not None and size <= 16 * 1024 * 1024:
            try:
                pe = pefile.PE(data=data, fast_load=True)
                pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
                ih = pe.get_imphash()
                if ih:
                    imphash = ih
            except Exception:
                pass

    ips: set[str] = set()
    domains: set[str] = set()
    ja3s: set[str] = set()
    ja4s: set[str] = set()

    # Pure-Python PCAP / PCAPNG network observable extraction (IPs, DNS, TLS SNI, HTTP Host, JA3, JA4)
    try:
        from sandanalyze.pcap_analyzer import analyze_pcap_file, is_pcap_magic

        if is_pcap_magic(data[:8]):
            pc = analyze_pcap_file(path)
            for fl in pc.get("flows", [])[:40]:
                for ip_k in ("src_ip", "dst_ip"):
                    ip = str(fl.get(ip_k) or "")
                    if ip and not ip.startswith(("0.", "127.", "255.")):
                        ips.add(ip)
            for d in pc.get("dns", [])[:40]:
                qn = str(d.get("qname") or "").lower().strip(".")
                if qn and "." in qn:
                    domains.add(qn)
            for t in pc.get("tls", [])[:40]:
                sni = str(t.get("sni") or "").lower().strip(".")
                if sni and "." in sni:
                    domains.add(sni)
                if t.get("ja3"):
                    ja3s.add(str(t["ja3"]))
                if t.get("ja4"):
                    ja4s.add(str(t["ja4"]))
            for h in pc.get("http", [])[:40]:
                host = str(h.get("host") or "").split(":")[0].lower().strip(".")
                if host and "." in host:
                    domains.add(host)
    except Exception:
        pass

    # Browser SQLite domain extraction
    if data[:16] == b"SQLite format 3\x00":
        try:
            from sandanalyze.browser_artifacts import analyze_browser_artifact, detect_browser_artifact

            if detect_browser_artifact(path, head=data[:512])["is_browser"]:
                br = analyze_browser_artifact(path, max_rows=100)
                for dom in br.get("domains", [])[:40]:
                    domains.add(dom)
        except Exception:
            pass

    for m in _IPV4_RE.findall(data):
        ip = m.decode("ascii", errors="ignore")
        if not ip.startswith(("0.", "127.", "255.", "1.0.", "2.5.", "1.2.", "1.3.", "2.16.")):
            ips.add(ip)
            if len(ips) >= 16:
                break
    for m in _URL_HOST_RE.findall(data):
        dom = m.decode("ascii", errors="ignore").lower().strip(".")
        if dom and "." in dom and not dom.endswith((".dll", ".exe", ".sys", ".png", ".xml")):
            domains.add(dom)
            if len(domains) >= 16:
                break

    return {
        "size": size,
        "sha256": sha256,
        "fuzzy": fuzzy,
        "rich_md5": rich_md5,
        "imphash": imphash,
        "ips": sorted(ips),
        "domains": sorted(domains),
        "ja3s": sorted(ja3s),
        "ja4s": sorted(ja4s),
    }


def build_pivot_graph(sample_dirs: list[str], max_files: int = 50) -> dict[str, Any]:
    """Build a multi-sample entity correlation graph linking samples by shared forensic artifacts."""
    samples: list[dict[str, Any]] = []
    seen_abs: set[str] = set()

    for sdir in sample_dirs:
        if not sdir or not os.path.isdir(sdir):
            continue
        for root, _dirs, files in os.walk(sdir):
            for fn in sorted(files):
                if fn.startswith("."):
                    continue
                p = os.path.abspath(os.path.join(root, fn))
                if p in seen_abs or len(samples) >= max_files:
                    continue
                try:
                    sz = os.path.getsize(p)
                    if sz == 0:
                        continue
                except OSError:
                    continue
                seen_abs.add(p)
                rel = os.path.relpath(p, sdir)
                ent = _extract_fast_entities(p)
                samples.append({"id": f"sample:{len(samples)}", "name": rel, "abs_path": p, **ent})

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    entity_to_samples: dict[tuple[str, str], list[str]] = {}

    for s in samples:
        nodes.append({
            "id": s["id"],
            "label": os.path.basename(s["name"]),
            "full_name": s["name"],
            "kind": "sample",
            "size": s["size"],
        })
        if s["rich_md5"]:
            entity_to_samples.setdefault(("rich_md5", s["rich_md5"]), []).append(s["id"])
        if s["imphash"]:
            entity_to_samples.setdefault(("imphash", s["imphash"]), []).append(s["id"])
        for ip in s["ips"]:
            entity_to_samples.setdefault(("ip", ip), []).append(s["id"])
        for dom in s["domains"]:
            entity_to_samples.setdefault(("domain", dom), []).append(s["id"])
        for ja3 in s.get("ja3s", []):
            entity_to_samples.setdefault(("ja3", ja3), []).append(s["id"])
        for ja4 in s.get("ja4s", []):
            entity_to_samples.setdefault(("ja4", ja4), []).append(s["id"])

    shared_entities: list[dict[str, Any]] = []
    for (ekind, eval_str), sids in entity_to_samples.items():
        if len(sids) < 2 and len(samples) > 1:
            continue
        if len(nodes) >= 140:
            break
        eid = f"{ekind}:{eval_str}"
        nodes.append({
            "id": eid,
            "label": eval_str if len(eval_str) <= 22 else f"{eval_str[:18]}…",
            "full_name": eval_str,
            "kind": ekind,
            "degree": len(sids),
        })
        for sid in sids:
            edges.append({"source": sid, "target": eid, "relation": ekind, "weight": 1})
        if len(sids) >= 2:
            shared_entities.append({"kind": ekind, "value": eval_str, "sample_count": len(sids)})

    # Direct sample-to-sample CTPH Fuzzy Hash similarity edges (>= 55%)
    fuzzy_links = 0
    for i in range(len(samples)):
        fi = samples[i]["fuzzy"]
        if not fi:
            continue
        for j in range(i + 1, len(samples)):
            fj = samples[j]["fuzzy"]
            if not fj:
                continue
            sim = compare_fuzzy_hashes(fi, fj)
            if sim >= 55:
                fuzzy_links += 1
                edges.append({
                    "source": samples[i]["id"],
                    "target": samples[j]["id"],
                    "relation": f"fuzzy_{sim}%",
                    "weight": sim,
                })

    shared_entities.sort(key=lambda x: x["sample_count"], reverse=True)
    return {
        "nodes": nodes,
        "edges": edges,
        "shared_entities": shared_entities[:40],
        "summary": {
            "sample_count": len(samples),
            "node_count": len(nodes),
            "edge_count": len(edges),
            "shared_entity_count": len(shared_entities),
            "fuzzy_links": fuzzy_links,
        },
    }
