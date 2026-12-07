"""One-Click DFIR Case Report Exporter (Standalone HTML & STIX 2.1 CTI Bundle).

Exports comprehensive inspection, pattern-free heuristics, RAM/PCAP/UFED/Docker/MBR/
Document/Windows-Artifact findings, and Super Timeline into:
1. Self-contained matte dark HTML report (`.html`)
2. STIX 2.1 JSON threat intelligence bundle (`.stix.json`)

For a native executable the report also carries what the file can do through the APIs it
imports: capabilities mapped to MITRE ATT&CK techniques (STIX `attack-pattern` objects linked to
the file with `uses` relationships), anti-debugging evidence, embedded cryptographic constants
and statically linked library versions. An import shows what a binary *can* do, not what it did.
"""

from __future__ import annotations

import datetime
import html
import json
import re
import uuid
from typing import Any

_TECHNIQUE_ID_RE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _utc_now_iso() -> str:
    return datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def collect_deep_findings(path: str) -> dict[str, Any] | None:
    """Capability / ATT&CK mapping, crypto constants and embedded libraries of a native executable.

    Containers, captures and images get nothing here: their findings come from the DFIR modules.
    """
    try:
        from sandanalyze.binary_facts import parse_binary, read_prefix

        if parse_binary(read_prefix(path, 64 * 1024)[0])["format"] not in ("pe", "elf", "macho"):
            return None
        from sandanalyze.api_catalogs import analyze_capabilities
        from sandanalyze.crypto_detect import detect_crypto_constants
        from sandanalyze.lib_fingerprint import fingerprint_libraries_in_file

        return {
            "capabilities": analyze_capabilities(path),
            "crypto": detect_crypto_constants(path),
            "libraries": fingerprint_libraries_in_file(path),
        }
    except Exception:
        return None


def export_stix21_bundle(filename: str, insp: dict[str, Any], deep: dict[str, Any] | None = None) -> dict[str, Any]:
    """Generate a valid STIX 2.1 JSON CTI Bundle from a sample's forensic inspection."""
    now = _utc_now_iso()
    objects: list[dict[str, Any]] = []
    refs: list[str] = []

    hashes = insp.get("hashes") or {}
    sha256_val = hashes.get("sha256", "")
    file_id = f"file--{uuid.uuid5(uuid.NAMESPACE_DNS, f'sandanalyze:{filename}:{sha256_val}')}"
    stix_hashes = {}
    if hashes.get("md5"):
        stix_hashes["MD5"] = hashes["md5"]
    if hashes.get("sha1"):
        stix_hashes["SHA-1"] = hashes["sha1"]
    if hashes.get("sha256"):
        stix_hashes["SHA-256"] = hashes["sha256"]
    objects.append({
        "type": "file",
        "spec_version": "2.1",
        "id": file_id,
        "name": filename,
        "size": insp.get("size") or 0,
        "hashes": stix_hashes,
    })
    refs.append(file_id)

    # Collect network observables from RAM / PCAP / Document
    ips: set[str] = set()
    domains: set[str] = set()
    urls: set[str] = set()

    mf = insp.get("memory_forensics") or {}
    net = mf.get("network") or {}
    ips.update((net.get("ips") or [])[:40])
    domains.update((net.get("domains") or [])[:40])
    domains.update((net.get("onions") or [])[:20])
    urls.update((net.get("urls") or [])[:40])

    pc = insp.get("pcap_info") or {}
    for d in (pc.get("dns") or [])[:40]:
        if d.get("qname"):
            domains.add(d["qname"])
    for f in (pc.get("flows") or [])[:30]:
        if f.get("dst_ip"):
            ips.add(f["dst_ip"])

    doc = insp.get("doc_info") or {}
    urls.update((doc.get("uris") or doc.get("urls") or [])[:30])

    for ip in sorted(ips)[:40]:
        oid = f"ipv4-addr--{uuid.uuid5(uuid.NAMESPACE_DNS, ip)}"
        objects.append({"type": "ipv4-addr", "spec_version": "2.1", "id": oid, "value": ip})
        refs.append(oid)
    for dom in sorted(domains)[:40]:
        oid = f"domain-name--{uuid.uuid5(uuid.NAMESPACE_DNS, dom)}"
        objects.append({"type": "domain-name", "spec_version": "2.1", "id": oid, "value": dom})
        refs.append(oid)
    for u in sorted(urls)[:40]:
        oid = f"url--{uuid.uuid5(uuid.NAMESPACE_URL, u)}"
        objects.append({"type": "url", "spec_version": "2.1", "id": oid, "value": u})
        refs.append(oid)

    # MITRE ATT&CK techniques the file can be used for, as `attack-pattern` objects linked with `uses`.
    techniques = ((deep or {}).get("capabilities") or {}).get("techniques") or []
    for technique in techniques:
        technique_id = str(technique.get("id") or "")
        if not _TECHNIQUE_ID_RE.fullmatch(technique_id):
            continue
        pattern_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, f'mitre-attack:{technique_id}')}"
        if any(obj["id"] == pattern_id for obj in objects):
            continue
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": pattern_id,
            "created": now,
            "modified": now,
            "name": technique.get("name") or technique_id,
            "description": f"Capability categories: {', '.join(technique.get('categories') or [])}.",
            "external_references": [{
                "source_name": "mitre-attack",
                "external_id": technique_id,
                "url": f"https://attack.mitre.org/techniques/{technique_id}/",
            }],
        })
        relationship_id = f"relationship--{uuid.uuid5(uuid.NAMESPACE_DNS, f'sandanalyze:{file_id}:uses:{pattern_id}')}"
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": relationship_id,
            "created": now,
            "modified": now,
            "relationship_type": "uses",
            "source_ref": file_id,
            "target_ref": pattern_id,
            "description": (
                "Inferred statically by SandAnalyze from the APIs the file imports "
                f"({', '.join(technique.get('categories') or [])}); an import shows what the file can do, not what it did."
            ),
        })
        refs.extend([pattern_id, relationship_id])

    heu = insp.get("heuristics") or {}
    rep_id = f"report--{uuid.uuid4()}"
    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": rep_id,
        "created": now,
        "modified": now,
        "name": f"SandAnalyze DFIR Report: {filename}",
        "description": (
            f"Format: {insp.get('format', 'Unknown')} | Arch: {insp.get('arch', '?')} | "
            f"Heuristic Verdict: {heu.get('verdict', 'N/A')} ({heu.get('risk_score', 0)}/100)"
        ),
        "report_types": ["malware", "observed-data"],
        "published": now,
        "object_refs": refs,
    })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def _capability_sections(deep: dict[str, Any] | None) -> list[str]:
    """HTML sections for what the file can do through its imports, and the crypto and libraries it embeds."""
    esc = html.escape
    capabilities = (deep or {}).get("capabilities") or {}
    crypto = (deep or {}).get("crypto") or {}
    libraries = (deep or {}).get("libraries") or {}
    sections: list[str] = []

    def table(title: str, headers: list[str], rows: list[str]) -> None:
        if rows:
            head = "".join(f"<th>{esc(header)}</th>" for header in headers)
            sections.append(f"<h3>{esc(title)}</h3><table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>")

    def severity_cell(severity: str) -> str:
        return f"<td class='sev-{esc(severity)}'>{esc(severity.upper())}</td>"

    if capabilities.get("techniques") or capabilities.get("capabilities") or capabilities.get("anti_debug_apis"):
        sections.append("""<section>
            <h2>Capabilities &amp; MITRE ATT&amp;CK (static)</h2>
            <p class="muted">Inferred from the APIs the file imports: an import shows what the file can do, not what it did. ATT&amp;CK IDs name the technique an API is typically used for.</p>""")
        table("MITRE ATT&CK Techniques", ["ATT&CK ID", "Technique", "Capability categories"], [
            f"<tr><td>{esc(t.get('id', ''))}</td><td>{esc(str(t.get('name', '')))}</td><td>{esc(', '.join(t.get('categories') or []))}</td></tr>"
            for t in capabilities.get("techniques") or []
        ])
        table("Imported capability APIs", ["Severity", "Capability", "API", "Description"], [
            f"<tr>{severity_cell(api['severity'])}<td>{esc(c['category'].replace('_', ' '))}</td><td>{esc(api['api'])}</td><td>{esc(api.get('description', ''))}</td></tr>"
            for c in capabilities.get("capabilities") or []
            for api in c.get("apis") or []
        ])
        table("Anti-debugging APIs", ["Severity", "API", "Description"], [
            f"<tr>{severity_cell(a['severity'])}<td>{esc(a['api'])}</td><td>{esc(a.get('description', ''))}</td></tr>"
            for a in capabilities.get("anti_debug_apis") or []
        ])
        sections.append("</section>")

    if (capabilities.get("anti_debug_instructions") or {}).get("hits"):
        sections.append("""<section>
            <h2>Anti-Debugging Instructions in the Code</h2>
            <p class="muted">Found by a linear disassembly of the executable sections; check a hit at its address before relying on it.</p>""")
        table("Instructions", ["Instruction", "Severity", "Description", "Count", "Addresses"], [
            f"<tr><td>{esc(name)}</td>{severity_cell(str(hit.get('severity', 'info')))}<td>{esc(str(hit.get('description', '')))}</td><td>{esc(str(hit['count']))}</td><td>{esc(', '.join(hit.get('addresses') or []))}</td></tr>"
            for name, hit in capabilities["anti_debug_instructions"]["hits"].items()
        ])
        sections.append("</section>")

    if crypto.get("algorithms") or libraries.get("libraries"):
        sections.append("<section><h2>Embedded Cryptographic Constants &amp; Libraries</h2>")
        table("Cryptographic algorithms", ["Algorithm", "Category", "Confidence", "Constants matched"], [
            f"<tr><td>{esc(algorithm['name'])}</td><td>{esc(algorithm['category'])}</td><td>{esc(algorithm['confidence'])}</td><td>{esc(', '.join(algorithm.get('constants_matched') or []))}</td></tr>"
            for algorithm in crypto.get("algorithms") or []
        ])
        table("Statically linked libraries", ["Library", "Version", "Evidence"], [
            f"<tr><td>{esc(entry['library'])}</td><td>{esc(str(entry.get('version', '')))}</td><td>{esc((entry.get('evidence') or [''])[0][:160])}</td></tr>"
            for entry in libraries.get("libraries") or []
        ])
        sections.append("</section>")
    return sections


def export_html_report(filename: str, insp: dict[str, Any], timeline: dict[str, Any] | None = None, notes: str = "", deep: dict[str, Any] | None = None) -> str:
    """Render a self-contained matte dark HTML DFIR case report."""
    esc = html.escape
    hashes = insp.get("hashes") or {}
    heu = insp.get("heuristics") or {}
    now = _utc_now_iso()

    def _kv_table(d: dict[str, Any]) -> str:
        rows = "".join(f"<tr><td class='k'>{esc(str(k))}</td><td class='v'>{esc(str(v))}</td></tr>" for k, v in d.items() if v not in ("", None, [], {}))
        return f"<table>{rows}</table>" if rows else "<p class='muted'>None</p>"

    sections_html: list[str] = []

    # 1. File Summary & Hashes
    sections_html.append(f"""
      <section>
        <h2>1. File Summary &amp; Cryptographic Hashes</h2>
        {_kv_table({
          'Filename': filename,
          'Format': insp.get('format', '—'),
          'Architecture': f"{insp.get('arch', '—')} ({insp.get('bits', '')}-bit)" if insp.get('bits') else insp.get('arch', '—'),
          'Size': f"{insp.get('size', 0):,} bytes",
          'Entropy': insp.get('entropy', '—'),
          'MD5': hashes.get('md5', '—'),
          'SHA1': hashes.get('sha1', '—'),
          'SHA256': hashes.get('sha256', '—'),
          'Imphash': insp.get('imphash', '—'),
        })}
      </section>""")

    # 2. Pattern-Free Heuristics
    if heu and (heu.get("findings") or heu.get("risk_score") is not None):
        f_rows = "".join(
            f"<tr><td class='sev-{esc(str(f.get('severity','info')).lower())}'>{esc(str(f.get('severity','info')).upper())}</td><td>{esc(str(f.get('category','')))}</td><td><strong>{esc(str(f.get('title','')))}</strong><br><span class='muted'>{esc(str(f.get('detail','')))}</span></td></tr>"
            for f in (heu.get("findings") or [])
        )
        sections_html.append(f"""
          <section>
            <h2>2. Pattern-Free Structural &amp; Behavioral Heuristics — {esc(str(heu.get('verdict', 'N/A')))} ({heu.get('risk_score', 0)}/100)</h2>
            <table><thead><tr><th>Severity</th><th>Category</th><th>Finding</th></tr></thead><tbody>{f_rows or '<tr><td colspan="3" class="muted">No anomalies</td></tr>'}</tbody></table>
          </section>""")

    # 3. Module-Specific Forensic Snapshot
    for key, title in (
        ("memory_forensics", "RAM / Memory Forensics"),
        ("pcap_info", "PCAP / PCAPNG Network Forensics"),
        ("ufed_info", "Cellebrite UFED Mobile Forensics"),
        ("docker_info", "Docker / OCI Container Forensics"),
        ("mbr_info", "MBR / GPT Disk Forensics"),
        ("win_artifact_info", "Windows Artifact / Registry Hive"),
        ("doc_info", "Document / Email Forensics"),
        ("firmware_info", "Firmware / IoT Image Analysis"),
    ):
        sub = insp.get(key)
        if sub:
            sections_html.append(f"""
              <section>
                <h2>{esc(title)}</h2>
                {_kv_table(sub.get('summary') or sub.get('meta') or {})}
              </section>""")

    # 4. What the executable can do through its imports
    sections_html.extend(_capability_sections(deep))

    # 5. Super Timeline (top 60 events)
    tl_events = (timeline or {}).get("events") or []
    if tl_events:
        t_rows = "".join(
            f"<tr><td>{esc(e.get('timestamp',''))}</td><td>{esc(e.get('source',''))}</td><td>{esc(e.get('category',''))}</td><td>{esc(e.get('detail',''))}</td></tr>"
            for e in tl_events[:60]
        )
        sections_html.append(f"""
          <section>
            <h2>Unified Super Timeline (Top {min(len(tl_events), 60)} of {len(tl_events)} UTC Events)</h2>
            <table><thead><tr><th>Timestamp (UTC)</th><th>Source</th><th>Category</th><th>Detail</th></tr></thead><tbody>{t_rows}</tbody></table>
          </section>""")

    if notes:
        sections_html.append(f"<section><h2>Analyst Notes</h2><pre>{esc(notes)}</pre></section>")

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>SandAnalyze DFIR Report — {esc(filename)}</title>
<style>
  body {{ background:#0d0e12; color:#e4e4e7; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; margin:24px auto; max-width:1080px; line-height:1.45; }}
  header {{ border-bottom:1px solid #27272f; padding-bottom:12px; margin-bottom:20px; display:flex; justify-content:space-between; align-items:baseline; }}
  h1 {{ margin:0; font-size:18px; color:#f4f4f5; }}
  h2 {{ font-size:13px; color:#93c5fd; margin:0 0 10px; border-bottom:1px solid #23232b; padding-bottom:4px; }}
  section {{ background:#13141a; border:1px solid #27272f; border-radius:4px; padding:12px 14px; margin-bottom:14px; }}
  table {{ width:100%; border-collapse:collapse; }}
  th, td {{ text-align:left; padding:5px 8px; border-bottom:1px solid #1e1f26; vertical-align:top; word-break:break-word; }}
  th {{ color:#a1a1aa; font-size:11px; }}
  td.k {{ width:180px; color:#93c5fd; }}
  .muted {{ color:#a1a1aa; }}
  .sev-high {{ color:#f87171; font-weight:700; }}
  .sev-medium {{ color:#fbbf24; font-weight:700; }}
  .sev-info {{ color:#60a5fa; font-weight:700; }}
  pre {{ white-space:pre-wrap; margin:0; background:#0d0e12; padding:8px; border:1px solid #23232b; }}
</style></head>
<body>
  <header>
    <h1>SandAnalyze DFIR Case Report — {esc(filename)}</h1>
    <span class="muted">Generated {esc(now)}</span>
  </header>
  {''.join(sections_html)}
</body></html>"""
