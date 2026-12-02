/* SandAnalyze Modular Frontend — Raw File Carver, Decoder Workbench & Case Pivot Graph */
async function loadCarver(filename, maxMb = 128) {
  const host = $("#insp-carver-body");
  if (!host || !filename) return;
  setLoading("#subtab-carver", true, `Carving embedded files from ${filename} (up to ${maxMb} MB)...`);
  try {
    renderCarver(await api(`/api/carve/${encodeURIComponent(filename)}?max_mb=${maxMb}`));
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Raw File Carver Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-carver", false);
  }
}

function renderCarver(cv) {
  const host = $("#insp-carver-body");
  if (!host) return;
  if (!cv) {
    host.innerHTML = `
      <div class="kbn-wrap">
        <div class="activity-block">
          <div class="pane-head">Raw Disk / RAM File Carver (PhotoRec-Style Structural Carving)</div>
          <div style="padding:14px;">
            <p class="muted" style="margin:0 0 12px;line-height:1.5;">Carves structurally validated <strong>PE, ELF, PDF, ZIP/OOXML, SQLite, Windows Registry (regf), EVTX, PNG, and JPEG</strong> files directly from raw disk sectors, formatted media, or RAM dumps without needing a filesystem table.</p>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
              <button type="button" class="btn btn-primary btn-sm" id="carve-run-btn">Run Raw File Carver (128 MB)</button>
              <button type="button" class="btn btn-sm" id="carve-run-512-btn">Deep Carve (512 MB)</button>
            </div>
          </div>
        </div>
      </div>`;
    $("#carve-run-btn")?.addEventListener("click", () => state.selectedSample && loadCarver(state.selectedSample, 128));
    $("#carve-run-512-btn")?.addEventListener("click", () => state.selectedSample && loadCarver(state.selectedSample, 512));
    return;
  }

  const s = cv.summary || {};
  const hits = cv.hits || [];
  const kinds = Object.entries(cv.by_kind || {});
  const encSample = encodeURIComponent(state.selectedSample || cv.filename || "");

  host.innerHTML = `
    <div class="kbn-wrap">
      <div class="kbn-toolbar">
        <div class="kbn-query-row">
          <div class="kbn-search-box">
            <span class="kbn-search-tag">CARVER</span>
            <input type="text" id="carve-text-filter" class="kbn-search-input" placeholder="Filter by offset, file type, detail, or SHA-256..." />
            <span class="kbn-hits-badge mono" id="carve-hits-badge">${hits.length} carved</span>
          </div>
          <div class="kbn-seg-group" role="group">
            <button type="button" class="kbn-seg-btn" id="carve-rescan-128">Scan 128 MB</button>
            <button type="button" class="kbn-seg-btn" id="carve-rescan-512">Deep 512 MB</button>
          </div>
        </div>
        <div class="kbn-filter-row">
          <div class="kbn-seg-group" role="group">
            <button type="button" class="kbn-sev-btn carve-kind-btn active" data-kind="all">All (${hits.length})</button>
            ${kinds.map(([k, v]) => `<button type="button" class="kbn-sev-btn carve-kind-btn" data-kind="${escapeHtml(k)}">${escapeHtml(k)} (${v})</button>`).join("")}
          </div>
          <span class="kbn-scope-label mono muted">${s.scanned_mb || 0} MB / ${formatBytes(cv.file_size || 0)}</span>
        </div>
      </div>

      <div class="activity-block kbn-table-card">
        <div class="pane-head kbn-table-head">
          <span>Raw File Carver — ${escapeHtml(cv.filename || "")}</span>
          <span class="mono muted" id="carve-showing-label">Showing ${hits.length} of ${hits.length} structurally validated files</span>
        </div>
        ${hits.length ? `
          <div class="kbn-table-scroll">
            <table class="kbn-table">
              <thead>
                <tr>
                  <th style="width:105px;">Offset</th>
                  <th style="width:155px;">File Type</th>
                  <th style="width:92px;">Size</th>
                  <th>Structural Details</th>
                  <th style="width:140px;">SHA-256</th>
                  <th style="width:165px;">Actions</th>
                </tr>
              </thead>
              <tbody>
                ${hits.map((h) => {
                  const dlUrl = `/api/carve/${encSample}/download?offset=${h.offset_int}&size=${h.size}&name=${encodeURIComponent(h.suggested_name || "")}`;
                  const searchTxt = `${h.offset} ${h.kind} ${h.detail} ${h.sha256} ${h.suggested_name}`.toLowerCase();
                  return `
                    <tr class="kbn-row sev-info carve-row" data-kind="${escapeHtml(h.kind)}" data-search="${escapeHtml(searchTxt)}">
                      <td class="mono asm-addr" style="white-space:nowrap;">${escapeHtml(h.offset)}</td>
                      <td><span class="kbn-src-badge">${escapeHtml(h.kind)}</span></td>
                      <td class="mono muted" style="white-space:nowrap;">${formatBytes(h.size || 0)}</td>
                      <td class="mono kbn-msg">${escapeHtml(h.detail || "—")}</td>
                      <td class="mono muted carve-copy-hash" data-hash="${escapeHtml(h.sha256 || "")}" title="Click to copy SHA-256" style="cursor:pointer;white-space:nowrap;font-size:11px;">${escapeHtml((h.sha256 || "").slice(0, 14))}…</td>
                      <td style="white-space:nowrap;">
                        <div style="display:inline-flex;gap:5px;align-items:center;">
                          <a class="btn-xs" href="${dlUrl}" download="${escapeHtml(h.suggested_name || "carved.bin")}" style="text-decoration:none;">Download</a>
                          <button type="button" class="btn-xs carve-ext-btn" data-off="${h.offset_int}" data-sz="${h.size}" data-name="${escapeHtml(h.suggested_name)}">Inspect</button>
                        </div>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>` : `<pre style="margin:0;padding:12px;">No structurally valid embedded files carved in scanned range.</pre>`}
      </div>
    </div>`;

  let activeKind = "all";
  const applyCarveFilter = () => {
    const q = ($("#carve-text-filter")?.value || "").trim().toLowerCase();
    let vis = 0;
    $$(".carve-row").forEach((r) => {
      const okK = activeKind === "all" || r.dataset.kind === activeKind;
      const okQ = !q || (r.dataset.search || "").includes(q);
      const show = okK && okQ;
      r.classList.toggle("hidden", !show);
      if (show) vis++;
    });
    const hb = $("#carve-hits-badge");
    if (hb) hb.textContent = `${vis} carved`;
    const sl = $("#carve-showing-label");
    if (sl) sl.textContent = `Showing ${vis} of ${hits.length} structurally validated files`;
  };

  $("#carve-rescan-128")?.addEventListener("click", () => state.selectedSample && loadCarver(state.selectedSample, 128));
  $("#carve-rescan-512")?.addEventListener("click", () => state.selectedSample && loadCarver(state.selectedSample, 512));
  $("#carve-text-filter")?.addEventListener("input", applyCarveFilter);
  $$(".carve-kind-btn").forEach((b) =>
    b.addEventListener("click", () => {
      activeKind = b.dataset.kind || "all";
      $$(".carve-kind-btn").forEach((x) => x.classList.toggle("active", x === b));
      applyCarveFilter();
    })
  );
  host.querySelectorAll(".carve-copy-hash").forEach((el) =>
    el.addEventListener("click", (ev) => {
      ev.stopPropagation();
      const h = el.dataset.hash || "";
      if (h && navigator.clipboard) navigator.clipboard.writeText(h).catch(() => {});
      showToast(`Copied SHA-256: ${h.slice(0, 24)}...`);
    })
  );
  host.querySelectorAll(".carve-ext-btn").forEach((btn) =>
    btn.addEventListener("click", async () => {
      if (!state.selectedSample) return;
      btn.disabled = true;
      try {
        const res = await api(`/api/carve/${encodeURIComponent(state.selectedSample)}/extract`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ offset: Number(btn.dataset.off), size: Number(btn.dataset.sz), suggested_name: btn.dataset.name }),
        });
        showToast(res.message || `Carved ${res.filename}`);
        await loadSamples();
        if (res.filename) selectSample(res.filename);
      } catch (err) {
        showToast(`Carve extract failed: ${err.message}`);
        btn.disabled = false;
      }
    })
  );
}

// ===========================================================================
// CyberChef-Style Decoder Workbench
// ===========================================================================
const _DECODER_OPS = [
  ["from_base64", "From Base64", false],
  ["from_hex", "From Hex", false],
  ["from_base32", "From Base32", false],
  ["xor", "XOR / Rolling XOR (key)", true],
  ["rc4", "RC4 Decrypt (key)", true],
  ["zlib_decompress", "Zlib / Raw Inflate", false],
  ["gzip_decompress", "Gzip Decompress", false],
  ["rot13", "ROT13", false],
  ["url_decode", "URL Decode", false],
  ["reverse_bytes", "Reverse Bytes", false],
  ["swap_endian16", "Swap Endian 16-bit", false],
  ["swap_endian32", "Swap Endian 32-bit", false],
  ["to_hex", "To Hex", false],
  ["to_base64", "To Base64", false],
];

function renderDecoderWorkbench() {
  const host = $("#insp-decoder-body");
  if (!host || host.dataset.ready === "1") return;
  host.dataset.ready = "1";
  const recipe = [{ op: "from_base64", arg: "" }];
  let lastOutputB64 = "";

  host.innerHTML = `
    <div class="kbn-wrap">
      <div class="kbn-toolbar">
        <div class="kbn-query-row" style="justify-content:space-between;">
          <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <span class="kbn-search-tag">DECODER</span>
            <select id="dec-in-mode" class="kbn-select">
              <option value="text">Input: Text / Base64</option>
              <option value="hex">Input: Hex Bytes</option>
              <option value="sample">Input: Selected Sample Slice</option>
            </select>
            <input type="text" id="dec-slice-off" class="kbn-select hidden" value="0x0" placeholder="Offset" style="width:90px !important;" />
            <input type="number" id="dec-slice-len" class="kbn-select hidden" value="4096" placeholder="Len" style="width:90px !important;" />
          </div>
          <div style="display:flex;gap:6px;">
            <button type="button" class="btn btn-sm btn-primary" id="dec-run-btn">Run Pipeline</button>
            <button type="button" class="btn btn-sm" id="dec-dl-btn" disabled>Download</button>
            <button type="button" class="btn btn-sm" id="dec-save-btn" disabled>Save &amp; Inspect</button>
          </div>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
        <div class="activity-block">
          <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
            <span>Recipe Chain (Ordered Steps)</span>
            <div style="display:flex;gap:4px;">
              <select id="dec-add-op" class="kbn-select" style="height:22px;">
                ${_DECODER_OPS.map(([id, lbl]) => `<option value="${id}">${escapeHtml(lbl)}</option>`).join("")}
              </select>
              <button type="button" class="btn-xs" id="dec-add-btn">+ Add Step</button>
            </div>
          </div>
          <div id="dec-recipe-list" style="padding:8px;display:flex;flex-direction:column;gap:6px;"></div>
        </div>

        <div class="activity-block">
          <div class="pane-head">Raw Input Data</div>
          <textarea id="dec-input-txt" rows="6" class="mono" placeholder="Paste Base64, Hex, XORed payload, or switch to 'Selected Sample Slice'..." style="width:100%;box-sizing:border-box;background:var(--bg);color:var(--text);border:none;padding:8px;font-size:11.5px;resize:vertical;"></textarea>
        </div>
      </div>

      <div id="dec-output-box"></div>
    </div>`;

  const renderRecipe = () => {
    const box = host.querySelector("#dec-recipe-list");
    if (!box) return;
    box.innerHTML = recipe.length
      ? recipe.map((st, idx) => {
          const meta = _DECODER_OPS.find((x) => x[0] === st.op) || [st.op, st.op, false];
          return `
            <div style="display:flex;gap:6px;align-items:center;background:var(--bg);border:1px solid var(--border);border-radius:3px;padding:4px 8px;">
              <span class="mono muted">#${idx + 1}</span>
              <strong class="mono" style="font-size:11.5px;">${escapeHtml(meta[1])}</strong>
              ${meta[2] ? `<input type="text" class="dec-step-arg kbn-select" data-idx="${idx}" value="${escapeHtml(st.arg || "")}" placeholder="Key (hex e.g. 0x5A or ASCII)" style="flex:1;height:22px;" />` : `<span style="flex:1;"></span>`}
              <button type="button" class="btn-xs dec-rm-step" data-idx="${idx}">x</button>
            </div>`;
        }).join("")
      : `<div class="muted" style="font-size:11.5px;">No steps added. Use "+ Add Step" above.</div>`;

    box.querySelectorAll(".dec-step-arg").forEach((inp) =>
      inp.addEventListener("input", () => { recipe[Number(inp.dataset.idx)].arg = inp.value; })
    );
    box.querySelectorAll(".dec-rm-step").forEach((b) =>
      b.addEventListener("click", () => { recipe.splice(Number(b.dataset.idx), 1); renderRecipe(); })
    );
  };

  const runDecode = async (saveAs = "") => {
    const mode = host.querySelector("#dec-in-mode")?.value || "text";
    const body = { steps: recipe };
    if (mode === "sample") {
      if (!state.selectedSample) { showToast("Select a sample first."); return; }
      body.sample = state.selectedSample;
      body.offset = host.querySelector("#dec-slice-off")?.value || "0x0";
      body.length = Number(host.querySelector("#dec-slice-len")?.value || 4096);
    } else {
      body.input_mode = mode;
      body.data = host.querySelector("#dec-input-txt")?.value || "";
    }
    if (saveAs) body.save_as = saveAs;
    try {
      const res = await api("/api/decode", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      lastOutputB64 = res.output_b64 || "";
      host.querySelector("#dec-dl-btn").disabled = !lastOutputB64;
      host.querySelector("#dec-save-btn").disabled = !lastOutputB64;
      if (res.saved_as) {
        showToast(`Saved decoded payload as ${res.saved_as}`);
        await loadSamples();
        selectSample(res.saved_as);
        return;
      }
      const outBox = host.querySelector("#dec-output-box");
      if (outBox) {
        const magicHi = /PE\/MZ|ELF|Mach-O|PDF|ZIP|SQLite|Registry/i.test(res.magic || "");
        outBox.innerHTML = `
          <div class="activity-block" style="margin-bottom:8px;">
            <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
              <span>Pipeline Telemetry (${(res.trace || []).length - 1} steps)</span>
              <span class="fa-badge ${magicHi ? "sev-high" : "sev-info"}">${escapeHtml(res.magic || "Binary")} · ${formatBytes(res.size || 0)} · H=${res.entropy}</span>
            </div>
            <table class="kbn-table">
              <thead><tr><th>Step</th><th>Operation</th><th>Size</th><th>Entropy</th><th>Detected Magic</th></tr></thead>
              <tbody>
                ${(res.trace || []).map((tr) => `<tr><td class="mono muted">#${tr.step}</td><td class="mono"><strong>${escapeHtml(tr.op)}</strong>${tr.arg ? ` <span class="muted">(${escapeHtml(tr.arg)})</span>` : ""}</td><td class="mono muted">${formatBytes(tr.size)}</td><td class="mono">${tr.entropy}</td><td class="mono">${escapeHtml(tr.magic)}</td></tr>`).join("")}
              </tbody>
            </table>
          </div>
          <div class="activity-block">
            <div class="pane-head">Decoded Output Preview (ASCII · SHA-256: ${escapeHtml((res.sha256 || "").slice(0, 20))}…)</div>
            <pre style="margin:0;padding:10px;max-height:220px;overflow:auto;white-space:pre-wrap;word-break:break-all;">${escapeHtml(res.ascii_preview || "")}</pre>
          </div>`;
      }
    } catch (err) {
      showToast(`Decode error: ${err.message}`);
    }
  };

  host.querySelector("#dec-in-mode")?.addEventListener("change", (ev) => {
    const isSlice = ev.target.value === "sample";
    host.querySelector("#dec-slice-off")?.classList.toggle("hidden", !isSlice);
    host.querySelector("#dec-slice-len")?.classList.toggle("hidden", !isSlice);
  });
  host.querySelector("#dec-add-btn")?.addEventListener("click", () => {
    const op = host.querySelector("#dec-add-op")?.value || "xor";
    recipe.push({ op, arg: "" });
    renderRecipe();
  });
  host.querySelector("#dec-run-btn")?.addEventListener("click", () => runDecode(""));
  host.querySelector("#dec-save-btn")?.addEventListener("click", () => runDecode(`decoded_${Date.now()}.bin`));
  host.querySelector("#dec-dl-btn")?.addEventListener("click", () => {
    if (!lastOutputB64) return;
    const bin = atob(lastOutputB64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([arr], { type: "application/octet-stream" }));
    a.download = "decoded_output.bin";
    a.click();
  });
  renderRecipe();
}

// ===========================================================================
// Multi-Sample Case Entity Correlation / Pivot Graph (Pure SVG)
// ===========================================================================
async function loadPivotGraph() {
  const host = $("#insp-pivot-body");
  if (!host) return;
  setLoading("#subtab-pivot", true, "Correlating entities across workspace samples...");
  try {
    renderPivotGraph(await api("/api/pivot-graph"));
  } catch (err) {
    host.innerHTML = `<div class="activity-block"><div class="pane-head">Pivot Graph Error</div><pre>${escapeHtml(err.message)}</pre></div>`;
  } finally {
    setLoading("#subtab-pivot", false);
  }
}

function renderPivotGraph(pg) {
  const host = $("#insp-pivot-body");
  if (!host) return;
  if (!pg) {
    host.innerHTML = `
      <div class="kbn-wrap">
        <div class="activity-block">
          <div class="pane-head">Multi-Sample Case Entity Correlation / Pivot Graph</div>
          <div style="padding:14px;">
            <p class="muted" style="margin:0 0 12px;line-height:1.5;">Automatically correlates all samples across <code>uploads/</code> and <code>exefiles/</code> by shared <strong>IPs, Domains, PE Rich Header MD5, Imphash, and CTPH Fuzzy Similarity (&ge;55%)</strong> into an interactive SVG Pivot Graph.</p>
            <button type="button" class="btn btn-primary btn-sm" id="pivot-run-btn">Build Case Pivot Graph</button>
          </div>
        </div>
      </div>`;
    $("#pivot-run-btn")?.addEventListener("click", loadPivotGraph);
    return;
  }

  const s = pg.summary || {};
  const nodes = pg.nodes || [];
  const edges = pg.edges || [];
  const W = 900, H = 340, cx = W / 2, cy = H / 2;
  const sampleNodes = nodes.filter((n) => n.kind === "sample");
  const entNodes = nodes.filter((n) => n.kind !== "sample");
  const pos = {};
  sampleNodes.forEach((n, i) => {
    const ang = (2 * Math.PI * i) / Math.max(1, sampleNodes.length);
    pos[n.id] = { x: cx + Math.cos(ang) * 145, y: cy + Math.sin(ang) * 110 };
  });
  entNodes.forEach((n, i) => {
    const ang = (2 * Math.PI * i) / Math.max(1, entNodes.length);
    pos[n.id] = { x: cx + Math.cos(ang) * 330, y: cy + Math.sin(ang) * 140 };
  });

  const colorMap = { sample: "#3b82f6", ip: "#ef4444", domain: "#f59e0b", rich_md5: "#10b981", imphash: "#a78bfa" };
  const edgesSvg = edges.map((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return "";
    const isFuzzy = String(e.relation || "").startsWith("fuzzy_");
    return `<line x1="${a.x.toFixed(1)}" y1="${a.y.toFixed(1)}" x2="${b.x.toFixed(1)}" y2="${b.y.toFixed(1)}" stroke="${isFuzzy ? "#f472b6" : "rgba(148,163,184,0.35)"}" stroke-width="${isFuzzy ? 1.8 : 1.1}" ${isFuzzy ? 'stroke-dasharray="4,3"' : ""} />`;
  }).join("");

  const nodesSvg = nodes.map((n) => {
    const p = pos[n.id];
    if (!p) return "";
    const col = colorMap[n.kind] || "#94a3b8";
    const r = n.kind === "sample" ? 10 : 7;
    return `
      <g class="pivot-node" data-kind="${escapeHtml(n.kind)}" data-sample="${escapeHtml(n.full_name || "")}" style="cursor:${n.kind === "sample" ? "pointer" : "default"};">
        <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="${r}" fill="${col}" stroke="#0f1117" stroke-width="2" />
        <text x="${p.x.toFixed(1)}" y="${(p.y + r + 11).toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-size="9.5" font-family="var(--mono)">${escapeHtml(n.label)}</text>
      </g>`;
  }).join("");

  host.innerHTML = `
    <div class="kbn-wrap">
      <div class="activity-block">
        <div class="pane-head" style="display:flex;justify-content:space-between;align-items:center;">
          <span>Case Entity Correlation Graph (${s.sample_count || 0} samples · ${s.shared_entity_count || 0} shared IOCs · ${s.fuzzy_links || 0} fuzzy variant links)</span>
          <button type="button" class="btn-xs" id="pivot-refresh-btn">Refresh Graph</button>
        </div>
        <div class="tml-chart-wrap" style="padding:8px;">
          <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:340px;display:block;">
            ${edgesSvg}
            ${nodesSvg}
          </svg>
        </div>
        <div class="tml-legend-bar">
          <span class="tml-leg-item"><i style="background:#3b82f6;"></i>Sample (click to open)</span>
          <span class="tml-leg-item"><i style="background:#ef4444;"></i>Shared IP</span>
          <span class="tml-leg-item"><i style="background:#f59e0b;"></i>Shared Domain</span>
          <span class="tml-leg-item"><i style="background:#10b981;"></i>Rich Header MD5</span>
          <span class="tml-leg-item"><i style="background:#a78bfa;"></i>Imphash</span>
          <span class="tml-leg-item"><i style="background:#06b6d4;"></i>TLS JA3 MD5</span>
          <span class="tml-leg-item"><i style="background:#f472b6;"></i>CTPH Fuzzy &ge;55%</span>
        </div>
      </div>
      ${pg.shared_entities?.length ? (() => {
        const nodeById = {};
        (pg.nodes || []).forEach((n) => { nodeById[n.id] = n; });
        const totalSamples = Math.max(1, (pg.summary?.sample_count || (pg.nodes || []).filter((n) => n.kind === "sample").length));
        const kindMeta = {
          ip: { label: "SHARED IP", color: "#ef4444", sev: "sev-high" },
          domain: { label: "DOMAIN / SNI", color: "#f59e0b", sev: "sev-medium" },
          rich_md5: { label: "RICH MD5", color: "#10b981", sev: "sev-info" },
          imphash: { label: "IMPHASH", color: "#a78bfa", sev: "sev-info" },
          ja3: { label: "TLS JA3", color: "#06b6d4", sev: "sev-medium" },
        };
        return `
        <div class="activity-block kbn-table-card">
          <div class="pane-head kbn-table-head" style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
            <span style="display:inline-flex;align-items:center;gap:8px;">
              <span>Shared Cross-Sample Indicators (${pg.shared_entities.length})</span>
              <span class="kbn-hits-badge" id="pivot-ind-cnt">${pg.shared_entities.length} hits</span>
            </span>
            <input type="text" id="pivot-ind-filter" class="kbn-search-input" placeholder="Filter type, indicator, sample..." style="width:210px;height:24px;padding:2px 8px;background:var(--bg);border:1px solid var(--border);border-radius:3px;" />
          </div>
          <div class="kbn-table-scroll" style="max-height:320px;">
            <table class="kbn-table">
              <thead>
                <tr>
                  <th style="width:128px;">Indicator Type</th>
                  <th>Indicator / Fingerprint (click to copy)</th>
                  <th style="width:145px;">Coverage</th>
                  <th>Linked Samples (click to inspect)</th>
                </tr>
              </thead>
              <tbody>
                ${pg.shared_entities.map((se) => {
                  const eid = `${se.kind}:${se.value}`;
                  const linked = (pg.edges || [])
                    .filter((e) => e.target === eid && nodeById[e.source])
                    .map((e) => nodeById[e.source]);
                  const km = kindMeta[se.kind] || { label: String(se.kind || "IOC").toUpperCase(), color: "#60a5fa", sev: "sev-info" };
                  const pct = Math.min(100, Math.max(8, Math.round(((se.sample_count || linked.length) / totalSamples) * 100)));
                  const sb = `${se.kind} ${se.value} ${linked.map((x) => x.full_name || x.label).join(" ")}`.toLowerCase();
                  return `
                    <tr class="kbn-row ${km.sev} pivot-ind-row" data-search="${escapeHtml(sb)}">
                      <td><span class="kbn-cat-badge" style="border-color:${km.color}55;color:${km.color};font-weight:700;">${escapeHtml(km.label)}</span></td>
                      <td class="mono pivot-copy-ind" data-copy="${escapeHtml(se.value)}" style="cursor:pointer;color:#e4e4e7;" title="Click to copy indicator">${escapeHtml(se.value)}</td>
                      <td>
                        <div class="rh-count-cell">
                          <span class="rh-count-num">${se.sample_count}/${totalSamples}</span>
                          <div class="rh-bar-track"><div class="rh-bar-fill" style="width:${pct}%;background:${km.color};"></div></div>
                        </div>
                      </td>
                      <td>
                        <div style="display:flex;gap:5px;flex-wrap:wrap;">
                          ${linked.length
                            ? linked.map((sn) => `<button type="button" class="btn-xs pivot-open-sample" data-sample="${escapeHtml(sn.full_name || sn.label)}" title="Open ${escapeHtml(sn.full_name || sn.label)}">${escapeHtml(sn.label)}</button>`).join("")
                            : `<span class="mono muted">${se.sample_count} sample(s)</span>`}
                        </div>
                      </td>
                    </tr>`;
                }).join("")}
              </tbody>
            </table>
          </div>
        </div>`;
      })() : ""}
    </div>`;

  $("#pivot-refresh-btn")?.addEventListener("click", loadPivotGraph);
  host.querySelectorAll(".pivot-node[data-kind='sample']").forEach((g) =>
    g.addEventListener("click", () => {
      const fn = g.dataset.sample;
      if (fn) selectSample(fn);
    })
  );
  host.querySelectorAll(".pivot-open-sample").forEach((b) =>
    b.addEventListener("click", () => {
      const fn = b.dataset.sample;
      if (fn) selectSample(fn);
    })
  );
  host.querySelectorAll(".pivot-copy-ind").forEach((td) =>
    td.addEventListener("click", () => {
      const val = td.dataset.copy || "";
      if (!val) return;
      navigator.clipboard?.writeText(val).catch(() => {});
      showToast(`Copied indicator: ${val}`);
    })
  );
  host.querySelector("#pivot-ind-filter")?.addEventListener("input", (e) => {
    const q = (e.target.value || "").trim().toLowerCase();
    let vis = 0;
    host.querySelectorAll(".pivot-ind-row").forEach((r) => {
      const hide = Boolean(q && !r.dataset.search.includes(q));
      r.classList.toggle("hidden", hide);
      if (!hide) vis++;
    });
    const cnt = host.querySelector("#pivot-ind-cnt");
    if (cnt) cnt.textContent = `${vis} hits`;
  });
}

